"""SQLite (WAL) storage. Labels live on templates; events point at their template."""

from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS templates (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    template TEXT NOT NULL,
    sample TEXT NOT NULL,
    code TEXT,
    vendor_severity INTEGER,
    count INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    category TEXT,
    severity INTEGER,
    action_required INTEGER,
    confidence REAL,
    route TEXT NOT NULL DEFAULT 'pending',
    labeled_by TEXT,
    reason TEXT,
    laya_category TEXT,
    laya_confidence REAL,
    rule_category TEXT,
    probabilities TEXT,
    labeled_at REAL
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    source TEXT NOT NULL,
    host TEXT NOT NULL,
    template_id TEXT NOT NULL,
    text TEXT NOT NULL,
    fields TEXT
);
CREATE INDEX IF NOT EXISTS ix_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS ix_events_tpl ON events(template_id);
CREATE INDEX IF NOT EXISTS ix_events_src_ts ON events(source, ts);
CREATE INDEX IF NOT EXISTS ix_tpl_route ON templates(route);
"""

LABEL_COLS = ("category", "severity", "action_required", "confidence", "route", "labeled_by",
              "reason", "laya_category", "laya_confidence", "rule_category")


class Store:
    def __init__(self, path: str):
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=NORMAL")
        self.db.executescript(SCHEMA)

    # ------------------------------------------------------------ writes
    def insert_template(self, tid, source, template, sample, code, vendor_severity, ts) -> None:
        self.db.execute(
            "INSERT OR IGNORE INTO templates(id, source, template, sample, code, vendor_severity,"
            " first_seen, last_seen) VALUES (?,?,?,?,?,?,?,?)",
            (tid, source, template, sample, code, vendor_severity, ts, ts))

    def insert_events(self, rows: list[tuple]) -> None:
        self.db.executemany(
            "INSERT INTO events(ts, source, host, template_id, text, fields) VALUES (?,?,?,?,?,?)",
            rows)

    def bump_templates(self, counts: dict[str, tuple[int, float]]) -> None:
        self.db.executemany(
            "UPDATE templates SET count = count + ?, last_seen = MAX(last_seen, ?) WHERE id = ?",
            [(n, ts, tid) for tid, (n, ts) in counts.items()])

    def save_label(self, label: dict) -> None:
        sets = ", ".join(f"{c} = ?" for c in LABEL_COLS)
        self.db.execute(
            f"UPDATE templates SET {sets}, probabilities = ?, labeled_at = ? WHERE id = ?",
            [label.get(c) for c in LABEL_COLS]
            + [json.dumps(label.get("probabilities") or {}), time.time(), label["template_id"]])

    def prune(self, max_events: int) -> None:
        row = self.db.execute("SELECT MAX(id) FROM events").fetchone()
        if row[0] and row[0] > max_events:
            self.db.execute("DELETE FROM events WHERE id <= ?", (row[0] - max_events,))

    def commit(self) -> None:
        self.db.commit()

    # ------------------------------------------------------------ reads
    def all_templates(self) -> list[dict]:
        return [dict(r) for r in self.db.execute("SELECT * FROM templates")]

    def templates(self, route: str | None = None, source: str | None = None,
                  limit: int = 200) -> list[dict]:
        q, args = "SELECT * FROM templates WHERE 1=1", []
        if route:
            q += " AND route = ?"
            args.append(route)
        if source:
            q += " AND source = ?"
            args.append(source)
        q += " ORDER BY count DESC LIMIT ?"
        args.append(limit)
        out = []
        for r in self.db.execute(q, args):
            d = dict(r)
            d["probabilities"] = json.loads(d["probabilities"] or "{}")
            out.append(d)
        return out

    def events(self, source=None, category=None, min_severity=None, route=None, text=None,
               since=None, limit=200) -> list[dict]:
        q = ("SELECT e.id, e.ts, e.source, e.host, e.text, e.fields, e.template_id, t.category,"
             " t.severity, t.action_required, t.confidence, t.route, t.labeled_by, t.code"
             " FROM events e JOIN templates t ON t.id = e.template_id WHERE 1=1")
        args: list = []
        for col, val in (("e.source", source), ("t.category", category), ("t.route", route)):
            if val:
                q += f" AND {col} = ?"
                args.append(val)
        if min_severity is not None:
            q += " AND t.severity >= ?"
            args.append(min_severity)
        if text:
            q += " AND e.text LIKE ?"
            args.append(f"%{text}%")
        if since:
            q += " AND e.ts >= ?"
            args.append(since)
        q += " ORDER BY e.id DESC LIMIT ?"
        args.append(limit)
        rows = []
        for r in self.db.execute(q, args):
            d = dict(r)
            d["fields"] = json.loads(d["fields"] or "{}")
            rows.append(d)
        return rows

    def breakdown(self, since: float) -> dict:
        rows = self.db.execute(
            "SELECT e.source, COALESCE(t.category,'pending') cat, COALESCE(t.severity,0) sev,"
            " COUNT(*) n FROM events e JOIN templates t ON t.id = e.template_id"
            " WHERE e.ts >= ? GROUP BY 1,2,3", (since,)).fetchall()
        return [dict(r) for r in rows]
