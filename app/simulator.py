"""Synthetic but format-accurate traffic for VCO, vManage, HAProxy and Juniper.

Normal mode is mostly healthy chatter. `incident()` plays a correlated story for a while:
an ISP link in one branch dies -> SD-WAN tunnels and BGP drop -> HAProxy backends time out.
"""

from __future__ import annotations

import asyncio
import random
import time
from datetime import datetime, timezone

EDGES = ["edge-bogota-01", "edge-medellin-01", "edge-cali-02", "edge-barranquilla-01"]
VEDGES = ["vEdge-BR1", "vEdge-BR2", "vEdge-BR3", "cEdge-DC1"]
JUNIPERS = [("mx480-core", "router"), ("srx-edge-01", "firewall"), ("ex4300-acc", "switch")]
ISPS = ["Claro", "Movistar", "Tigo", "ETB"]
PATHS = ["/v1/orders", "/v1/payments", "/v1/users/{id}", "/health", "/v1/catalog", "/login"]


def _ip(prefix="10.") -> str:
    if prefix == "pub":
        return f"{random.choice([198, 203])}.{random.choice([51, 0])}.{random.randint(0, 113)}.{random.randint(1, 254)}"
    return f"10.{random.randint(0, 9)}.{random.randint(0, 255)}.{random.randint(1, 254)}"


def _syslog_ts() -> str:
    return datetime.now().strftime("%b %d %H:%M:%S").replace(" 0", "  ", 1)


def _pri(facility: int, sev: int) -> str:
    return f"<{facility * 8 + sev}>"


def _haproxy(incident: bool) -> str:
    path = random.choice(PATHS).replace("{id}", str(random.randint(1, 99999)))
    method = "POST" if path in ("/v1/payments", "/login") else "GET"
    srv = f"api0{random.randint(1, 3)}"
    r = random.random()
    if incident and r < 0.5:
        status, tt, term = random.choice([(503, random.randint(3000, 5100), "sC--"),
                                          (504, random.randint(5000, 30000), "sH--")])
    elif incident and r < 0.6:
        return (f"{_pri(16, 2)}{_syslog_ts()} lb01 haproxy[2211]: Server be_api/{srv} is DOWN, "
                f"reason: Layer4 timeout, check duration: 2001ms. 1 active and 0 backup servers left.")
    elif r < 0.02:
        return (f"{_pri(16, 5)}{_syslog_ts()} lb01 haproxy[2211]: Server be_api/{srv} is UP, "
                f"reason: Layer7 check passed, code: 200")
    elif r < 0.06:
        status, tt, term = random.choice([404, 401, 429]), random.randint(2, 40), "----"
    elif r < 0.08:
        status, tt, term = 200, random.randint(1200, 4000), "----"
    else:
        status, tt, term = random.choice([200, 200, 200, 201, 204, 302]), random.randint(1, 120), "----"
    now = datetime.now().strftime("%d/%b/%Y:%H:%M:%S.%f")[:-3]
    return (f"{_pri(16, 6)}{_syslog_ts()} lb01 haproxy[2211]: {_ip()}:{random.randint(1024, 65535)} "
            f"[{now}] fe_https~ be_api/{srv} 0/0/1/{max(tt - 2, 0)}/{tt} {status} "
            f"{random.randint(120, 9000)} - - {term} {random.randint(10, 300)}/{random.randint(10, 300)}/"
            f"{random.randint(0, 50)}/{random.randint(0, 20)}/0 0/0 \"{method} {path} HTTP/1.1\"")


def _juniper(incident: bool) -> str:
    host, kind = random.choice(JUNIPERS)
    r = random.random()
    ts = _syslog_ts()
    if incident and r < 0.35:
        peer = random.choice(["10.1.1.2", "10.1.1.6"])
        return random.choice([
            f"{_pri(3, 3)}{ts} mx480-core rpd[1876]: BGP_IO_ERROR_CLOSE_SESSION: BGP peer {peer} "
            f"(External AS 65010): Error event Connection reset by peer(104) for I/O session - closing it",
            f"{_pri(3, 4)}{ts} mx480-core rpd[1876]: RPD_BGP_NEIGHBOR_STATE_CHANGED: BGP peer {peer} "
            f"(External AS 65010) changed state from Established to Idle (event RecvNotify)",
            f"{_pri(23, 3)}{ts} mx480-core mib2d[1702]: SNMP_TRAP_LINK_DOWN: ifIndex {random.randint(500, 600)}, "
            f"ifAdminStatus up(1), ifOperStatus down(2), ifName xe-0/1/{random.randint(0, 3)}",
        ])
    if r < 0.12:
        return (f"{_pri(10, 4)}{ts} srx-edge-01 sshd[{random.randint(3000, 9000)}]: SSHD_LOGIN_FAILED: "
                f"Login failed for user '{random.choice(['admin', 'root', 'oracle', 'test'])}' from host '{_ip('pub')}'")
    if r < 0.30:
        return (f"{_pri(23, 6)}{ts} srx-edge-01 RT_FLOW: RT_FLOW_SESSION_DENY: session denied "
                f"{_ip('pub')}/{random.randint(1024, 65535)}->{_ip()}/{random.choice([22, 23, 445, 3389])} "
                f"0x0 junos-{random.choice(['ssh', 'telnet', 'smb', 'rdp'])} {random.choice([6, 17])}(0) deny-all "
                f"untrust trust UNKNOWN UNKNOWN N/A(N/A) ge-0/0/0.0 No policy deny")
    if r < 0.36:
        return (f"{_pri(23, 5)}{ts} {host} mgd[{random.randint(1000, 9999)}]: UI_COMMIT: User "
                f"'{random.choice(['netops', 'jperez', 'automation'])}' requested 'commit' operation "
                f"(comment: change {random.randint(1000, 9999)})")
    if r < 0.40:
        return (f"{_pri(23, 6)}{ts} {host} mgd[{random.randint(1000, 9999)}]: UI_LOGIN_EVENT: User "
                f"'netops' login, class 'j-super-user' [{random.randint(1000, 9999)}], ssh-connection "
                f"'{_ip()} 52114 {_ip()} 22', client-mode 'cli'")
    if r < 0.43:
        return (f"{_pri(0, 4)}{ts} mx480-core chassisd[1500]: CHASSISD_FRU_HIGH_TEMP_CONDITION: "
                f"FPC {random.randint(0, 3)} temperature {random.randint(70, 85)} degrees C exceeds threshold")
    if r < 0.47:
        return (f"{_pri(23, 6)}{ts} ex4300-acc mib2d[1702]: SNMP_TRAP_LINK_UP: ifIndex {random.randint(500, 600)}, "
                f"ifAdminStatus up(1), ifOperStatus up(1), ifName ge-0/0/{random.randint(0, 47)}")
    return (f"{_pri(23, 6)}{ts} ex4300-acc lldpd[1890]: LLDP_NEIGHBOR_UP: A neighbor has come up "
            f"for the LLDP protocol on interface ge-0/0/{random.randint(0, 47)}")


def _vmanage(incident: bool) -> dict:
    host = random.choice(VEDGES)
    sysip = f"1.1.1.{VEDGES.index(host) + 1}"
    color = random.choice(["biz-internet", "mpls", "public-internet"])
    r = random.random()
    base = {"host-name": host, "system-ip": sysip, "site-id": 100 + VEDGES.index(host),
            "eventTime": int(time.time() * 1000)}
    if incident and r < 0.5:
        return {**base, "eventname": random.choice(["bfd-state-change", "control-connection-state-change"]),
                "severity": "Critical", "component": "BFD",
                "details": f"new-state=down; color={color}; remote-system-ip=1.1.1.{random.randint(1, 4)}"}
    if r < 0.15:
        return {**base, "eventname": "app-route-sla-violation", "severity": "Major", "component": "AppRoute",
                "details": f"sla-class=Voice; latency={random.randint(150, 400)}ms; loss={random.randint(1, 9)}%; color={color}"}
    if r < 0.22:
        return {**base, "eventname": "template-attach", "severity": "Medium", "component": "Template",
                "details": f"user=netops; template=Branch-Std-v{random.randint(2, 9)}; status=success"}
    if r < 0.27:
        return {**base, "eventname": "interface-state-change", "severity": "Critical", "component": "VPN",
                "details": f"if-name=ge0/{random.randint(0, 3)}; new-state=down; vpn-id=0"}
    if r < 0.35:
        return {**base, "eventname": "aaa-admin-login-fail", "severity": "Major", "component": "Security",
                "details": f"user={random.choice(['admin', 'root'])}; remote-host={_ip('pub')}; reason=invalid-password"}
    if r < 0.42:
        return {**base, "eventname": "cpu-usage", "severity": "Medium", "component": "System",
                "details": f"cpu-load={random.randint(80, 99)}%"}
    return {**base, "eventname": random.choice(["bfd-state-change", "omp-peer-state-change"]),
            "severity": "Info", "component": "BFD",
            "details": f"new-state=up; color={color}; remote-system-ip=1.1.1.{random.randint(1, 4)}"}


def _vco(incident: bool) -> dict:
    edge = random.choice(EDGES)
    isp = random.choice(ISPS)
    r = random.random()
    base = {"enterprise": "Banco", "edgeName": edge, "eventTime": datetime.now(timezone.utc).isoformat()}
    if incident and r < 0.5:
        edge = "edge-bogota-01"
        return {**base, "edgeName": edge, **random.choice([
            {"event": "LINK_DEAD", "category": "EDGE", "severity": "ERROR",
             "message": f"Link GE3 ({isp}) is dead"},
            {"event": "VPN_TUNNEL_DOWN", "category": "EDGE", "severity": "ERROR",
             "message": f"VPN tunnel to {_ip()} went down"},
            {"event": "EDGE_HA_FAILOVER", "category": "EDGE", "severity": "WARNING",
             "message": "HA failover, standby is now active"}])}
    if r < 0.10:
        return {**base, "event": "LINK_QUALITY_DEGRADED", "category": "EDGE", "severity": "WARNING",
                "message": f"Link GE{random.randint(2, 4)} ({isp}) quality degraded: loss {random.randint(2, 8)}%, jitter {random.randint(20, 60)}ms"}
    if r < 0.16:
        return {**base, "event": "MGD_CONF_APPLIED", "category": "EDGE", "severity": "INFO",
                "message": f"Applied new configuration version {random.randint(100, 999)}"}
    if r < 0.22:
        return {**base, "event": "USER_LOGIN", "category": "USER", "severity": "INFO",
                "message": f"User {random.choice(['netops@banco', 'soc@banco'])} logged in to Enterprise portal"}
    if r < 0.25:
        return {**base, "event": "LINK_DEAD", "category": "EDGE", "severity": "ERROR",
                "message": f"Link GE{random.randint(2, 4)} ({isp}) is dead"}
    if r < 0.30:
        return {**base, "event": "LINK_ALIVE", "category": "EDGE", "severity": "INFO",
                "message": f"Link GE{random.randint(2, 4)} ({isp}) is alive"}
    return {**base, "event": "EDGE_HEARTBEAT", "category": "EDGE", "severity": "INFO",
            "message": "Edge heartbeat received"}


GENERATORS = {"haproxy": _haproxy, "juniper": _juniper, "vmanage": _vmanage, "vco": _vco}


class Simulator:
    def __init__(self, pipeline, rate: float):
        self.pipeline = pipeline
        self.rate = rate
        self.running = False
        self.incident_until = 0.0
        self._task: asyncio.Task | None = None

    @property
    def incident_active(self) -> bool:
        return time.time() < self.incident_until

    def incident(self, seconds: int = 45) -> None:
        self.incident_until = time.time() + seconds

    def start(self) -> None:
        if not self.running:
            self.running = True
            self._task = asyncio.create_task(self._loop())

    def stop(self) -> None:
        self.running = False
        if self._task:
            self._task.cancel()

    async def _loop(self) -> None:
        tick = 0.1
        carry = {s: 0.0 for s in GENERATORS}
        while self.running:
            inc = self.incident_active
            for src, gen in GENERATORS.items():
                rate = self.rate * (3 if inc and src in ("haproxy", "vco") else 1)
                carry[src] += rate * tick
                n, carry[src] = int(carry[src]), carry[src] - int(carry[src])
                for _ in range(n):
                    self.pipeline.ingest(src, gen(inc))
            await asyncio.sleep(tick)
