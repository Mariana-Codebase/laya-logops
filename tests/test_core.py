import os
import time

os.environ["LAYA_ENABLED"] = "0"
os.environ["SYSLOG_ENABLED"] = "0"
os.environ["SIMULATOR_AUTOSTART"] = "0"
os.environ["LOGOPS_DB"] = ":memory:"

from app.classifier import TemplateJob, fuse  # noqa: E402
from app.parsers import parse  # noqa: E402
from app.simulator import GENERATORS  # noqa: E402
from app.templating import template_id  # noqa: E402

HAPROXY_503 = ('<134>Dec 16 10:00:01 lb01 haproxy[2211]: 10.0.0.5:51234 [16/Dec/2026:10:00:01.123] '
               'fe_https~ be_api/api02 0/0/1/5019/5021 503 212 - - sC-- 12/12/3/1/0 0/0 '
               '"POST /v1/payments HTTP/1.1"')
JUNOS_BGP = ('<27>Dec 16 10:00:01 mx480-core rpd[1876]: BGP_IO_ERROR_CLOSE_SESSION: BGP peer 10.1.1.2 '
             '(External AS 65010): Error event Connection reset by peer(104)')


def test_haproxy_http():
    ev = parse("haproxy", HAPROXY_503)
    assert ev.code == "http-5xx" and ev.vendor_severity == 2
    assert ev.fields["status"] == 503 and ev.fields["time_ms"] == 5021
    assert "HTTP 503 POST /v1/payments" in ev.text


def test_haproxy_server_down():
    ev = parse("haproxy", "<130>Dec 16 10:00:01 lb01 haproxy[1]: Server be_api/api01 is DOWN, reason: Layer4 timeout, check duration: 2001ms.")
    assert ev.code == "server-down" and ev.vendor_severity == 2


def test_juniper():
    ev = parse("juniper", JUNOS_BGP)
    assert ev.code == "BGP_IO_ERROR_CLOSE_SESSION" and ev.host == "mx480-core"
    assert ev.fields["peer"] == "10.1.1.2" and ev.vendor_severity == 2


def test_vmanage_and_vco_json():
    vm = parse("vmanage", {"eventname": "bfd-state-change", "severity": "Critical",
                           "host-name": "vEdge-BR3", "details": "new-state=down"})
    assert vm.code == "bfd-state-change" and vm.vendor_severity == 3 and vm.host == "vEdge-BR3"
    vc = parse("vco", {"event": "LINK_DEAD", "severity": "ERROR", "edgeName": "edge-bogota-01",
                       "message": "Link GE3 (Claro) is dead", "eventTime": "2026-12-16T10:00:00Z"})
    assert vc.code == "LINK_DEAD" and vc.vendor_severity == 2 and vc.ts > 0


def test_templates_collapse_variables():
    a = parse("juniper", JUNOS_BGP)
    b = parse("juniper", JUNOS_BGP.replace("10.1.1.2", "10.9.9.9").replace("65010", "65020"))
    assert template_id("juniper", a.signature)[0] == template_id("juniper", b.signature)[0]
    # but different HTTP statuses stay different patterns
    ok = parse("haproxy", HAPROXY_503.replace(" 503 ", " 200 ").replace("sC--", "----"))
    assert template_id("haproxy", ok.signature)[0] != template_id("haproxy", parse("haproxy", HAPROXY_503).signature)[0]


def test_every_simulated_log_parses():
    for src, gen in GENERATORS.items():
        for inc in (False, True):
            for _ in range(200):
                assert parse(src, gen(inc)) is not None, src


def _answers(cat, conf, sev=1.0, act=0.7):
    return {"category": {"choice": cat, "answer_confidence": conf, "probabilities": {cat: conf}},
            "severity": {"score": sev}, "action_required": {"noul": act}}


def test_fuse_agreement_conflict_and_unsure():
    job = TemplateJob("t1", "juniper", "BGP peer reset", "BGP_IO_ERROR_CLOSE_SESSION", 2)
    assert fuse(job, _answers("connectivity", 0.4), 0.55).route == "auto"          # agree
    lbl = fuse(job, _answers("security", 0.3), 0.55)                                # Laya unsure
    assert lbl.route == "auto" and lbl.category == "connectivity" and lbl.labeled_by == "rules"
    assert fuse(job, _answers("security", 0.9), 0.55).route == "review"            # confident conflict
    unknown = TemplateJob("t2", "juniper", "something odd happened", "WEIRD_THING", None)
    assert fuse(unknown, _answers("performance", 0.3), 0.55).route == "review"
    assert fuse(unknown, _answers("performance", 0.8), 0.55).route == "auto"
    assert fuse(unknown, None, 0.55).route == "review"                              # Laya offline


def test_api_ingest_and_human_label():
    from fastapi.testclient import TestClient
    from app.main import app
    with TestClient(app) as c:
        r = c.post("/ingest/juniper", content=JUNOS_BGP + "\n" + JUNOS_BGP.replace("10.1.1.2", "10.1.1.6"))
        assert r.json() == {"accepted": 2, "received": 2}
        r = c.post("/ingest/vco", json=[{"event": "WEIRD", "edgeName": "e1", "message": "odd"}])
        assert r.json()["accepted"] == 1
        time.sleep(1.2)  # worker (rules only here) labels new templates
        evs = c.get("/api/events?source=juniper").json()
        assert len(evs) == 2 and evs[0]["category"] == "connectivity"
        review = c.get("/api/templates?route=review").json()
        assert [t["code"] for t in review] == ["WEIRD"]
        c.post(f"/api/templates/{review[0]['id']}/label",
               json={"category": "routine", "severity": 0, "action_required": False})
        assert c.get("/api/templates?route=review").json() == []
        assert c.get("/api/export/labels").json()[0]["labels"]["category"] == "routine"
        assert c.post("/ingest/nope", content="x").status_code == 404


def test_interface_names_collapse():
    a = parse("juniper", "<190>Dec 16 10:00:01 ex4300-acc lldpd[1890]: LLDP_NEIGHBOR_UP: A neighbor has come up for the LLDP protocol on interface ge-0/0/12")
    b = parse("juniper", "<190>Dec 16 10:00:01 ex4300-acc lldpd[1890]: LLDP_NEIGHBOR_UP: A neighbor has come up for the LLDP protocol on interface ge-0/0/3")
    assert template_id("juniper", a.signature)[0] == template_id("juniper", b.signature)[0]


def test_template_count_stays_small():
    ids = set()
    for src, gen in GENERATORS.items():
        for inc in (False, True):
            for _ in range(500):
                ev = parse(src, gen(inc))
                ids.add(template_id(src, ev.signature)[0])
    assert len(ids) < 250, len(ids)


def test_access_key():
    from fastapi.testclient import TestClient
    from app.config import settings
    from app.main import app
    object.__setattr__(settings, "access_key", "s3cret")
    try:
        with TestClient(app) as c:
            assert c.get("/api/summary").status_code == 401
            assert c.get("/healthz").status_code == 200
            assert c.post("/ingest/vco", json={"event": "X"}, headers={"X-API-Key": "s3cret"}).status_code == 200
            assert c.get("/?key=s3cret").status_code == 200          # sets the cookie
            assert c.get("/api/summary").status_code == 200          # cookie now works
            c.cookies.clear()
            assert c.get("/api/summary?key=wrong").status_code == 401
    finally:
        object.__setattr__(settings, "access_key", "")
