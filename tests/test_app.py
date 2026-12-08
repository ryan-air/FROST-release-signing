"""End-to-end test of the multi-window app: coordinator, release console and three
maintainer apps, wired together in memory (no sockets, workspace in a temp dir)."""

import time

import pytest

from app import common
from app.maintainer import create_maintainer_app
from app.portal import create_portal_app
from release import participant
from release.coordinator import create_app

COORD = "http://coord"
MAINTAINERS = {i: f"http://m{i}" for i in (1, 2, 3)}


@pytest.fixture
def system(monkeypatch, tmp_path):
    monkeypatch.setattr(common, "WORKSPACE", tmp_path / "workspace")
    common.keys_dir().mkdir(parents=True)
    apps = {COORD: create_app(threshold=2, n=3)}
    for i, url in MAINTAINERS.items():
        apps[url] = create_maintainer_app(i, COORD)

    def fake_http(method, url, body=None):
        for base, a in apps.items():
            if url.startswith(base):
                resp = a.test_client().open(url.removeprefix(base), method=method, json=body)
                return resp.status_code, resp.get_json(silent=True) or {}
        raise ConnectionError(url)

    monkeypatch.setattr(participant, "http", fake_http)
    portal = create_portal_app(COORD, MAINTAINERS).test_client()
    ms = {i: apps[url].test_client() for i, url in MAINTAINERS.items()}
    return portal, ms


def wait(pred, timeout=30):
    end = time.time() + timeout
    while time.time() < end:
        v = pred()
        if v:
            return v
        time.sleep(0.05)
    raise AssertionError("timed out")


def ceremony(portal, ms):
    assert portal.post("/api/ceremony").get_json()["ok"]
    for m in ms.values():
        assert m.post("/api/dkg").status_code == 200
    for m in ms.values():
        wait(lambda m=m: m.get("/api/state").get_json()["key"])
    keys = {i: m.get("/api/state").get_json()["key"] for i, m in ms.items()}
    assert len({k["group_public_key"] for k in keys.values()}) == 1
    assert len({k["share_fingerprint"] for k in keys.values()}) == 3


def request(portal, ms, version):
    assert portal.post("/api/request", json={"source": "myapp", "version": version}).get_json()["ok"]
    for m in ms.values():
        wait(lambda m=m: m.get("/api/state").get_json()["request"])


def result(portal):
    return wait(lambda: portal.get("/api/state").get_json()["sign"].get("result"))


def test_sign_publish_verify_tamper(system):
    portal, ms = system
    ceremony(portal, ms)
    request(portal, ms, "1.0")
    assert ms[1].get("/api/state").get_json()["request"]["matches_local"] is True
    ms[1].post("/api/approve")
    ms[3].post("/api/approve")
    res = result(portal)
    assert res["ok"] and res["signers"] == [1, 3]
    tr = res["trace"]  # public FROST values shown on the presenter page
    assert [x["id"] for x in tr["signers"]] == [1, 3] and all(x["share_ok"] for x in tr["signers"])
    assert tr["equation_ok"] and res["signature"] == tr["R"] + tr["z"]

    st = wait(lambda: (s := portal.get("/api/state").get_json())["mirror"] and s)
    assert st["mirror"] == ["myapp-1.0"]
    v = portal.post("/api/verify", json={"release": "myapp-1.0"}).get_json()
    assert v["ok"] and v["signature_ok"] and v["files_ok"]

    t = portal.post("/api/tamper", json={"release": "myapp-1.0"}).get_json()
    assert t["path"] == "lib/greeting.py" and "Hacked" in t["change"]
    v = portal.post("/api/verify", json={"release": "myapp-1.0"}).get_json()
    assert not v["ok"] and v["changed"] == ["lib/greeting.py"] and v["signature_ok"]

    portal.post("/api/restore", json={"release": "myapp-1.0"})
    assert portal.post("/api/verify", json={"release": "myapp-1.0"}).get_json()["ok"]


def test_compromised_maintainer_is_named(system):
    portal, ms = system
    ceremony(portal, ms)
    request(portal, ms, "1.1")
    ms[3].post("/api/compromise", json={"on": True})
    ms[1].post("/api/approve")
    ms[3].post("/api/approve")
    res = result(portal)
    assert not res["ok"] and res["culprit"] == 3
    assert {x["id"]: x["share_ok"] for x in res["trace"]["signers"]} == {1: True, 3: False}
    assert portal.get("/api/state").get_json()["mirror"] == []


def test_decline_and_stolen_share(system):
    portal, ms = system
    ceremony(portal, ms)
    request(portal, ms, "2.0")
    ms[2].post("/api/decline")
    ms[1].post("/api/approve")
    sign = wait(lambda: (s := portal.get("/api/state").get_json()["sign"])["declined"] and s["approved"] and s)
    assert sign["declined"] == [2] and sign["approved"] == [1] and not sign["result"]

    stolen = portal.post("/api/attack/stolen", json={"maintainer": 2}).get_json()
    assert stolen["ok"] and stolen["accepted"] is False


def test_portal_rejects_bad_input(system):
    portal, _ = system
    assert portal.post("/api/request", json={"source": "myapp", "version": ""}).status_code == 400
    assert portal.post("/api/request", json={"source": "../..", "version": "1"}).status_code == 400


def test_presenter_window_drives_everything(system):
    """The one-window page: ceremony, approvals via the proxy, then a new ceremony
    clears bundles signed by the old key, and reset goes back to no keys."""
    portal, _ = system
    assert b"Threshold release signing" in portal.get("/").data
    assert portal.post("/api/demo/ceremony").get_json()["ok"]
    st = wait(lambda: (s := portal.get("/api/state").get_json()) and all(m["has_key"] for m in s["maintainers"].values()) and s)
    assert len({m["key"]["group_public_key"] for m in st["maintainers"].values()}) == 1

    assert portal.post("/api/request", json={"source": "myapp", "version": "1.0"}).get_json()["ok"]
    wait(lambda: portal.get("/api/m/1/state").get_json()["request"])
    assert portal.post("/api/m/1/approve").status_code == 200
    assert portal.post("/api/m/3/approve").status_code == 200
    assert result(portal)["ok"]
    wait(lambda: portal.get("/api/state").get_json()["mirror"])
    assert "Hello" in portal.get("/api/m/1/file?path=lib/greeting.py").get_json()["content"]

    # only whitelisted maintainer actions are proxied
    assert portal.post("/api/m/1/reset").status_code == 404
    assert portal.get("/api/m/9/state").status_code == 404

    assert portal.post("/api/demo/ceremony").get_json()["ok"]
    st = portal.get("/api/state").get_json()
    assert st["mirror"] == [] and st["sign"]["session"] is None

    assert portal.post("/api/demo/reset").get_json()["ok"]
    st = portal.get("/api/state").get_json()
    assert not any(m["has_key"] for m in st["maintainers"].values())
