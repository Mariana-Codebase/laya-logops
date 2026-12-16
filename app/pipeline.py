"""Ingestion pipeline: parse -> template -> tag from cache -> buffer -> SQLite.

Hot path is pure Python and O(1) per log: Laya never sits on it. New templates are queued
to the Laya worker; once labeled, every past and future log of that pattern carries the tags
(labels are joined from the template at read time).
"""

from __future__ import annotations

import asyncio
import json
import logging
import queue
import time
from collections import defaultdict, deque
from dataclasses import asdict

from .classifier import Label, LayaWorker, TemplateJob
from .config import SOURCES, settings
from .parsers import parse
from .store import Store
from .templating import template_id

log = logging.getLogger("logops.pipeline")

LIVE_BUFFER = 120


class Pipeline:
    def __init__(self, store: Store, start_worker: bool = True):
        self.store = store
        self.labels: "queue.Queue[Label]" = queue.Queue()
        self.worker = LayaWorker(self.labels.put)
        self.cache: dict[str, dict] = {t["id"]: t for t in store.all_templates()}
        self._events: list[tuple] = []
        self._counts: dict[str, list] = {}
        self.live: deque = deque(maxlen=LIVE_BUFFER)
        self.totals = defaultdict(int)
        self.errors = defaultdict(int)
        # events per second, per source, last 60 s
        self._rate_now = defaultdict(int)
        self.rates: dict[str, deque] = {s: deque([0] * 60, maxlen=60) for s in SOURCES}
        if start_worker:
            self.worker.start()
            # Templates left unlabeled by a previous run go back on the queue.
            for t in self.cache.values():
                if t.get("route") == "pending":
                    self._submit(t["id"], t["source"], t["sample"], t.get("code") or "",
                                 t.get("vendor_severity"))

    def _submit(self, tid, source, text, code, vsev):
        self.worker.submit(TemplateJob(tid, source, text, code, vsev))

    # ------------------------------------------------------------ hot path
    def ingest(self, source: str, raw) -> dict | None:
        try:
            ev = parse(source, raw)
        except Exception:
            self.errors[source] += 1
            log.debug("parse failed for %s: %r", source, raw, exc_info=True)
            return None
        if ev is None:
            return None
        tid, tpl = template_id(source, ev.signature)
        cached = self.cache.get(tid)
        if cached is None:
            cached = {"id": tid, "source": source, "template": tpl, "sample": ev.text,
                      "code": ev.code, "vendor_severity": ev.vendor_severity, "count": 0,
                      "route": "pending", "category": None, "severity": ev.vendor_severity}
            self.cache[tid] = cached
            self.store.insert_template(tid, source, tpl, ev.text, ev.code, ev.vendor_severity, ev.ts)
            self._submit(tid, source, ev.text, ev.code, ev.vendor_severity)
        cached["count"] = cached.get("count", 0) + 1

        self._events.append((ev.ts, source, ev.host, tid, ev.text, json.dumps(ev.fields)))
        c = self._counts.setdefault(tid, [0, ev.ts])
        c[0] += 1
        c[1] = max(c[1], ev.ts)
        self.totals[source] += 1
        self._rate_now[source] += 1
        item = {"ts": ev.ts, "source": source, "host": ev.host, "text": ev.text,
                "template_id": tid, "code": ev.code}
        self.live.append(item)
        return item

    # ------------------------------------------------------------ background loops
    def flush(self) -> int:
        n = len(self._events)
        if n:
            events, self._events = self._events, []
            counts, self._counts = self._counts, {}
            self.store.insert_events(events)
            self.store.bump_templates({k: (v[0], v[1]) for k, v in counts.items()})
        applied = 0
        while True:
            try:
                label = self.labels.get_nowait()
            except queue.Empty:
                break
            self.apply_label(asdict(label))
            applied += 1
        if n or applied:
            self.store.commit()
        return n

    def apply_label(self, label: dict) -> None:
        self.store.save_label(label)
        cached = self.cache.get(label["template_id"])
        if cached is not None:
            cached.update({k: v for k, v in label.items() if k != "probabilities"})

    def tick_rates(self) -> None:
        for s in SOURCES:
            self.rates[s].append(self._rate_now.pop(s, 0))

    async def run(self) -> None:
        last_rate = time.monotonic()
        last_prune = time.monotonic()
        while True:
            await asyncio.sleep(settings.flush_ms / 1000)
            try:
                self.flush()
                now = time.monotonic()
                if now - last_rate >= 1.0:
                    self.tick_rates()
                    last_rate = now
                if now - last_prune >= 30:
                    self.store.prune(settings.max_events)
                    self.store.commit()
                    last_prune = now
            except Exception:
                log.exception("flush loop error")

    # ------------------------------------------------------------ views
    def tag(self, item: dict) -> dict:
        t = self.cache.get(item["template_id"], {})
        return {**item, "category": t.get("category"), "severity": t.get("severity"),
                "action_required": t.get("action_required"), "route": t.get("route", "pending"),
                "labeled_by": t.get("labeled_by"), "confidence": t.get("confidence")}

    def snapshot(self) -> dict:
        tpls = list(self.cache.values())
        routes = defaultdict(int)
        by_cat = defaultdict(int)
        for t in tpls:
            routes[t.get("route") or "pending"] += 1
        # category mix over the live window, weighted by real event volume
        for item in self.live:
            by_cat[self.cache.get(item["template_id"], {}).get("category") or "pending"] += 1
        return {
            "ts": time.time(),
            "rates": {s: list(self.rates[s]) for s in SOURCES},
            "totals": dict(self.totals),
            "parse_errors": dict(self.errors),
            "templates": {"total": len(tpls), **routes},
            "categories_live": dict(by_cat),
            "laya": {"status": self.worker.status, "error": self.worker.error,
                     "backlog": self.worker.backlog, "labeled": self.worker.labeled,
                     "ms_per_template": round(self.worker.last_ms, 1)},
            "live": [self.tag(i) for i in list(self.live)[-60:]][::-1],
        }
