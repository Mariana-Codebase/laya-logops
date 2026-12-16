"""Vendor knowledge: known event codes -> category prior.

Rules are the prior, Laya is the judge for everything else. When both agree the label goes
straight to `auto`; when they disagree it goes to a human. Codes come from vendor docs:
Junos system log reference, HAProxy log format, vManage alarm names, VCO event list.
"""

import re

CATEGORIES = ("security", "connectivity", "performance", "configuration", "routine")

# (regex over code or text, category). First match wins.
_RULES: list[tuple[re.Pattern, str]] = [
    # security
    (re.compile(r"LOGIN_FAILED|AUTH_FAIL|RT_FLOW_SESSION_DENY|RT_SCREEN|RT_IDP|IDP_ATTACK|"
                r"LOGIN_FAILURE|BRUTE|INTRUSION|USER_LOGIN_FAILED|security-event|"
                r"aaa-.*fail|unauthorized", re.I), "security"),
    # configuration
    (re.compile(r"UI_COMMIT|UI_CFG_AUDIT|COMMIT|MGD_CONF|CONFIG_|template.*(change|push|attach)|"
                r"policy.*(activat|update)|SOFTWARE_UPGRADE|software-update", re.I), "configuration"),
    # connectivity
    (re.compile(r"LINK_DOWN|LINK_UP|LINK_DEAD|LINK_ALIVE|SNMP_TRAP_LINK|BGP_|RPD_BGP|RPD_OSPF|"
                r"OSPF_NBR|EDGE_DOWN|EDGE_UP|EDGE_OFFLINE|VPN_TUNNEL|TUNNEL_DOWN|HA_FAILOVER|"
                r"interface-state|bfd-state|control-(node|vbond)|omp-(peer|state)|"
                r"server-(up|down)", re.I), "connectivity"),
    # performance
    (re.compile(r"http-5xx|sla-violation|QOE|LINK_QUALITY|latency|packet.?loss|jitter|"
                r"cpu-usage|memory-usage|CHASSISD_.*TEMP|queue.*full|timeout", re.I), "performance"),
    # routine
    (re.compile(r"http-2xx|http-3xx|HEARTBEAT|EDGE_ALIVE|LLDP_NEIGHBOR_UP|\bUSER_LOGIN\b|UI_LOGIN_EVENT",
                re.I), "routine"),
]


def rule_category(code: str, text: str) -> str | None:
    hay = f"{code} {text}"
    for rx, cat in _RULES:
        if rx.search(hay):
            return cat
    return None
