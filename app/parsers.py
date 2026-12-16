"""Vendor parsers: raw log (syslog line or JSON event) -> normalized Event.

Each parser fills three things the rest of the pipeline relies on:
  * `text`      readable sentence that Laya reads (vendor + device + what happened)
  * `signature` the part that defines the log *pattern*; variables get masked into a template
  * `code`      vendor event code when there is one (BGP_IO_ERROR..., LINK_DEAD, http-5xx...)
"""

from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

# Normalized severity levels shared by every source.
SEVERITY_LEVELS = ("info", "minor", "major", "critical")

# syslog severity (PRI % 8) -> normalized level
_SYSLOG_SEV = {0: 3, 1: 3, 2: 3, 3: 2, 4: 1, 5: 0, 6: 0, 7: 0}

_SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?\s*"
    r"(?:(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2})\s+)?"
    r"(?P<host>[\w.\-]+)\s+"
    r"(?P<proc>[\w.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)


@dataclass
class Event:
    source: str
    host: str
    text: str
    signature: str
    code: str = ""
    vendor_severity: int | None = None
    ts: float = field(default_factory=time.time)
    raw: str = ""
    fields: dict[str, Any] = field(default_factory=dict)


def _syslog(line: str) -> dict[str, Any] | None:
    m = _SYSLOG_RE.match(line.strip())
    if not m:
        return None
    d = m.groupdict()
    sev = None
    if d["pri"] is not None:
        sev = _SYSLOG_SEV.get(int(d["pri"]) % 8)
    d["severity"] = sev
    return d


# ---------------------------------------------------------------- HAProxy

_HAPROXY_HTTP = re.compile(
    r"(?P<client>[\d.:a-fA-F]+):\d+\s+\[[^\]]+\]\s+(?P<frontend>\S+)\s+"
    r"(?P<backend>[^/\s]+)/(?P<server>\S+)\s+"
    r"(?P<tq>-?\d+)/(?P<tw>-?\d+)/(?P<tc>-?\d+)/(?P<tr>-?\d+)/(?P<tt>\+?\d+)\s+"
    r"(?P<status>\d{3})\s+(?P<bytes>\d+)\s+\S+\s+\S+\s+(?P<term>\S{4})\s+"
    r"(?P<conns>[\d/]+)\s+(?P<queues>[\d/]+)\s+\"(?P<method>[A-Z]+)\s+(?P<path>\S+)"
)
_HAPROXY_SERVER_STATE = re.compile(
    r"(?:Server|Backup Server)\s+(?P<backend>[^/\s]+)/(?P<server>\S+)\s+is\s+(?P<state>UP|DOWN)"
    r"(?:,\s*reason:\s*(?P<reason>[^,]+))?"
)


def _path_shape(path: str) -> str:
    path = path.split("?", 1)[0]
    return re.sub(r"/\d+|/[0-9a-f]{8,}(?=/|$)", "/:id", path)


def parse_haproxy(raw: str | dict) -> Event | None:
    line = raw if isinstance(raw, str) else json.dumps(raw)
    sl = _syslog(line) or {"host": "haproxy", "msg": line, "severity": None, "proc": "haproxy"}
    msg = sl["msg"]
    host = sl["host"]

    m = _HAPROXY_HTTP.search(msg)
    if m:
        g = m.groupdict()
        status = int(g["status"])
        total_ms = int(g["tt"].lstrip("+"))
        slow = total_ms >= 1000
        term = g["term"]
        method, path = g["method"], _path_shape(g["path"])
        code = f"http-{status // 100}xx"
        sev = 2 if status >= 500 else 1 if (status >= 400 or slow) else 0
        text = (f"HAProxy load balancer {host}: HTTP {status} {method} {path} "
                f"via backend {g['backend']}/{g['server']} in {total_ms} ms"
                + (f", termination state {term}" if term != "----" else ""))
        sig = f"http{status} {method} {path} {g['backend']} slow={slow} term={term[:2]}"
        return Event("haproxy", host, text, sig, code, sev, raw=line, fields={
            "client": g["client"], "frontend": g["frontend"], "backend": g["backend"],
            "server": g["server"], "status": status, "time_ms": total_ms,
            "method": method, "path": g["path"], "termination": term})

    m = _HAPROXY_SERVER_STATE.search(msg)
    if m:
        g = m.groupdict()
        state = g["state"]
        reason = (g.get("reason") or "").strip()
        code = f"server-{state.lower()}"
        text = f"HAProxy load balancer {host}: server {g['backend']}/{g['server']} is {state}" + (
            f", reason: {reason}" if reason else "")
        return Event("haproxy", host, text, f"server {g['backend']} {state} {reason}", code,
                     2 if state == "DOWN" else 0, raw=line,
                     fields={"backend": g["backend"], "server": g["server"], "state": state})

    text = f"HAProxy load balancer {host}: {msg}"
    return Event("haproxy", host, text, msg, "", sl.get("severity"), raw=line)


# ---------------------------------------------------------------- Juniper (Junos syslog)

_JUNOS_TAG = re.compile(r"^(?P<tag>[A-Z][A-Z0-9_]{3,}):\s*(?P<body>.*)$")


def parse_juniper(raw: str | dict) -> Event | None:
    line = raw if isinstance(raw, str) else json.dumps(raw)
    sl = _syslog(line)
    if not sl:
        return Event("juniper", "junos", f"Juniper device: {line}", line, raw=line)
    msg, host, proc = sl["msg"], sl["host"], sl["proc"]
    tm = _JUNOS_TAG.match(msg)
    tag = tm.group("tag") if tm else ""
    body = tm.group("body") if tm else msg
    text = f"Juniper device {host}, process {proc}: {tag + ': ' if tag else ''}{body}"
    fields: dict[str, Any] = {"process": proc}
    ifname = re.search(r"ifName\s+([\w\-/.:]+)", body)
    if ifname:
        fields["interface"] = ifname.group(1)
    peer = re.search(r"peer\s+(\d+\.\d+\.\d+\.\d+)", body)
    if peer:
        fields["peer"] = peer.group(1)
    return Event("juniper", host, text, f"{proc} {tag} {body}", tag, sl["severity"],
                 raw=line, fields=fields)


# ---------------------------------------------------------------- Cisco vManage (SD-WAN)

_VMANAGE_SEV = {"critical": 3, "major": 2, "medium": 1, "minor": 1, "warning": 1,
                "info": 0, "informational": 0, "cleared": 0}


def _maybe_json(raw: str | dict) -> dict | None:
    if isinstance(raw, dict):
        return raw
    s = raw.strip()
    brace = s.find("{")
    if brace < 0:
        return None
    try:
        return json.loads(s[brace:])
    except json.JSONDecodeError:
        return None


def parse_vmanage(raw: str | dict) -> Event | None:
    """vManage alarms/events as delivered by its webhook or REST export (JSON)."""
    d = _maybe_json(raw)
    if d is None:
        sl = _syslog(raw) or {"host": "vmanage", "msg": raw, "severity": None}
        return Event("vmanage", sl["host"], f"Cisco vManage SD-WAN {sl['host']}: {sl['msg']}",
                     sl["msg"], "", sl["severity"], raw=str(raw))
    name = str(d.get("eventname") or d.get("rule_name_display") or d.get("type") or "event")
    host = str(d.get("host-name") or d.get("host_name") or d.get("system-ip") or "vmanage")
    sev_name = str(d.get("severity", "")).lower()
    details = d.get("details") or d.get("message") or ""
    if isinstance(details, dict):
        details = "; ".join(f"{k}={v}" for k, v in details.items())
    component = d.get("component", "")
    text = (f"Cisco vManage SD-WAN alarm {sev_name or 'event'} on {host}: {name}"
            + (f" ({component})" if component else "") + (f": {details}" if details else ""))
    return Event("vmanage", host, text, f"{name} {sev_name} {component} {details}", name,
                 _VMANAGE_SEV.get(sev_name), raw=json.dumps(d),
                 fields={k: d[k] for k in ("system-ip", "site-id", "component", "severity") if k in d})


# ---------------------------------------------------------------- VMware VeloCloud Orchestrator

_VCO_SEV = {"emergency": 3, "alert": 3, "critical": 3, "error": 2, "warning": 1,
            "notice": 0, "info": 0, "debug": 0}


def parse_vco(raw: str | dict) -> Event | None:
    """VCO events (event.getEnterpriseEvents / webhook payloads) as JSON."""
    d = _maybe_json(raw)
    if d is None:
        sl = _syslog(raw) or {"host": "vco", "msg": raw, "severity": None}
        return Event("vco", sl["host"], f"VeloCloud SD-WAN {sl['host']}: {sl['msg']}",
                     sl["msg"], "", sl["severity"], raw=str(raw))
    name = str(d.get("event") or d.get("eventName") or "EVENT")
    edge = str(d.get("edgeName") or d.get("edge") or d.get("hostname") or "vco")
    sev_name = str(d.get("severity", "")).lower()
    message = str(d.get("message") or d.get("detail") or "")
    category = d.get("category", "")
    text = f"VeloCloud SD-WAN edge {edge}: {name}" + (f" ({category})" if category else "") + (
        f": {message}" if message else "")
    return Event("vco", edge, text, f"{name} {category} {message}", name,
                 _VCO_SEV.get(sev_name), raw=json.dumps(d),
                 fields={k: d[k] for k in ("enterprise", "category", "severity", "link") if k in d})


PARSERS = {"haproxy": parse_haproxy, "juniper": parse_juniper,
           "vmanage": parse_vmanage, "vco": parse_vco}


def parse(source: str, raw: str | dict) -> Event | None:
    parser = PARSERS.get(source)
    if parser is None:
        raise ValueError(f"unknown source {source!r}")
    if isinstance(raw, str) and not raw.strip():
        return None
    ev = parser(raw)
    if ev is not None and isinstance(raw, dict) and raw.get("eventTime"):
        ev.ts = _parse_ts(raw["eventTime"]) or ev.ts
    return ev


def _parse_ts(value: Any) -> float | None:
    if isinstance(value, (int, float)):
        return value / 1000 if value > 1e12 else float(value)
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).astimezone(timezone.utc).timestamp()
    except ValueError:
        return None
