"""Laya-backed template labeler.

Laya runs in one background thread on a queue of *new templates*, never on every log line.
Each answer is fused with the vendor rule prior and gets a route: `auto` or `review`.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from dataclasses import dataclass
from typing import Callable

from .config import settings
from .rules import CATEGORIES, rule_category

log = logging.getLogger("logops.laya")

CATEGORY_CRITERIA = {
    "security": "security event: login failure, authentication error, denied or blocked traffic, "
                "attack, intrusion, firewall deny",
    "connectivity": "connectivity event: link, interface, port, tunnel, VPN, BGP or OSPF peer, "
                    "neighbor, session or edge went down, up, flapped, dead or was reset",
    "performance": "performance event: high latency, packet loss, jitter, slow response, timeout, "
                   "server errors 5xx, queue full, CPU or memory high",
    "configuration": "configuration event: config commit, template change, policy update, "
                     "software upgrade, user changed settings",
    "routine": "routine event: successful request, HTTP 2xx, health check ok, heartbeat, "
               "normal informational status",
}
assert tuple(CATEGORY_CRITERIA) == CATEGORIES

QUESTIONS = {
    "category": {"type": "choice",
                 "instructions": "Classify this network device log message by what happened.",
                 "criteria": CATEGORY_CRITERIA},
    "severity": {"type": "score",
                 "instructions": "How severe is this for network operations?",
                 "criteria": ["informational, nothing wrong", "minor, degraded but working",
                              "major, service affected", "critical, outage"]},
    "action_required": {"type": "noul",
                        "instructions": "Does a network engineer need to investigate or act on this?"},
}


@dataclass
class TemplateJob:
    template_id: str
    source: str
    text: str
    code: str
    vendor_severity: int | None


@dataclass
class Label:
    template_id: str
    category: str
    severity: int
    action_required: bool
    confidence: float
    route: str            # auto | review
    labeled_by: str       # laya | laya+rules | rules | human
    reason: str
    laya_category: str | None
    laya_confidence: float | None
    rule_category: str | None
    probabilities: dict


def fuse(job: TemplateJob, answers: dict | None, threshold: float) -> Label:
    """Combine Laya's answer with the vendor rule prior. Pure function, unit tested."""
    rule = rule_category(job.code, job.text)

    if answers is None:  # Laya disabled or failed: rules only, everything unknown to review
        cat = rule or "routine"
        sev = job.vendor_severity if job.vendor_severity is not None else 0
        return Label(job.template_id, cat, sev, sev >= 2, 1.0 if rule else 0.0,
                     "auto" if rule else "review", "rules",
                     "vendor rule" if rule else "no rule and Laya offline",
                     None, None, rule, {})

    c = answers["category"]
    laya_cat, laya_conf = c["choice"], float(c["answer_confidence"])
    laya_sev = int(round(float(answers["severity"]["score"])))
    act = float(answers["action_required"]["noul"])
    sev = job.vendor_severity if job.vendor_severity is not None else laya_sev

    if rule is None:
        route = "auto" if laya_conf >= threshold else "review"
        cat, by = laya_cat, "laya"
        reason = (f"Laya {laya_conf:.0%} confident" if route == "auto"
                  else f"Laya unsure ({laya_conf:.0%}), no vendor rule")
        conf = laya_conf
    elif rule == laya_cat:
        cat, by, route, conf = rule, "laya+rules", "auto", max(laya_conf, 0.9)
        reason = "Laya and vendor rule agree"
    elif laya_conf < threshold:
        cat, by, route, conf = rule, "rules", "auto", 0.8
        reason = f"vendor rule wins, Laya unsure ({laya_conf:.0%})"
    else:
        cat, by, route, conf = rule, "rules", "review", laya_conf
        reason = f"conflict: rule says {rule}, Laya says {laya_cat} ({laya_conf:.0%})"

    # Routine traffic never needs a human, whatever the noul head says.
    action = cat != "routine" and (act >= 0.5 or sev >= 2)
    return Label(job.template_id, cat, sev, action, round(conf, 4), route, by, reason,
                 laya_cat, round(laya_conf, 4), rule, c.get("probabilities", {}))


class LayaWorker:
    """Single background thread that drains new templates in small batches."""

    def __init__(self, on_label: Callable[[Label], None]):
        self.on_label = on_label
        self.q: "queue.Queue[TemplateJob]" = queue.Queue()
        self.agent = None
        self.status = "disabled" if not settings.laya_enabled else "loading"
        self.error = ""
        self.labeled = 0
        self.last_ms = 0.0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, name="laya-worker", daemon=True)

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()

    def submit(self, job: TemplateJob) -> None:
        self.q.put(job)

    @property
    def backlog(self) -> int:
        return self.q.qsize()

    def _load(self) -> None:
        if not settings.laya_enabled:
            return
        try:
            import laya
            t = time.perf_counter()
            self.agent = laya.load(settings.model_path, device=settings.device)
            self.status = "ready"
            log.info("Laya loaded from %s in %.1fs", settings.model_path, time.perf_counter() - t)
        except Exception as exc:  # model missing, no torch, etc. Keep the platform running.
            self.status, self.error = "error", str(exc)
            log.exception("Laya failed to load, falling back to vendor rules")

    def _run(self) -> None:
        self._load()
        while not self._stop.is_set():
            try:
                first = self.q.get(timeout=0.5)
            except queue.Empty:
                continue
            batch = [first]
            while len(batch) < settings.classify_batch:
                try:
                    batch.append(self.q.get_nowait())
                except queue.Empty:
                    break
            self._label(batch)

    def _label(self, batch: list[TemplateJob]) -> None:
        answers: list[dict | None] = [None] * len(batch)
        if self.agent is not None:
            t = time.perf_counter()
            try:
                results = self.agent.predict_batch([j.text for j in batch], QUESTIONS)
                answers = [r["answers"] for r in results]
            except Exception:
                log.exception("Laya batch failed, using rules for %d templates", len(batch))
            self.last_ms = (time.perf_counter() - t) * 1000 / len(batch)
        for job, ans in zip(batch, answers):
            self.on_label(fuse(job, ans, settings.review_threshold))
            self.labeled += 1
