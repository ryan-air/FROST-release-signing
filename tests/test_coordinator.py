"""End-to-end test of the networked flow: coordinator + 3 maintainer clients.

Participant HTTP calls are routed into the Flask app in memory (no sockets).
"""

import threading
from pathlib import Path

import pytest

from release import participant
from release.cli import verify_release
from release.coordinator import create_app
from release.manifest import build_manifest
from release.store import load_group, pkg_to_json

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "myapp"
SERVER = "http://coord"


@pytest.fixture
def app(monkeypatch):
    app = create_app(threshold=2, n=3)

    def fake_http(method, url, body=None):
        resp = app.test_client().open(url.removeprefix(SERVER), method=method, json=body)
        return resp.status_code, resp.get_json() or {}

    monkeypatch.setattr(participant, "http", fake_http)
    return app


def run_threads(targets):
    errors = []

    def wrap(fn):
        try:
            fn()
        except Exception as e:  # surface thread failures in the test
            errors.append(e)

    threads = [threading.Thread(target=wrap, args=(t,)) for t in targets]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=60)
    assert not errors, errors


def dkg_all(keys: Path):
    run_threads([lambda i=i: participant.run_dkg(SERVER, i, 2, 3, keys) for i in (1, 2, 3)])


def test_networked_dkg_sign_verify(app, tmp_path):
    keys = tmp_path / "keys"
    dkg_all(keys)
    pkg = load_group(keys)
    for i in (1, 2, 3):
        assert (keys / f"maintainer{i}" / "share.json").exists()

    manifest = build_manifest(EXAMPLE, "myapp", "1.0")
    participant.http("POST", f"{SERVER}/sign/start", {"manifest": manifest, "group": pkg_to_json(pkg)})
    run_threads([
        lambda: participant.approve(SERVER, 1, keys, EXAMPLE, auto_yes=True),
        lambda: participant.approve(SERVER, 3, keys, None, auto_yes=True),
    ])
    result = participant.wait_for(f"{SERVER}/sign/result")
    assert result["ok"] and result["signers"] == [1, 3]

    pem = (keys / "group_public_key.pem").read_bytes()
    assert verify_release(EXAMPLE, manifest, bytes.fromhex(result["signature"]), pem)


def test_networked_cheater_is_named(app, tmp_path):
    keys = tmp_path / "keys"
    dkg_all(keys)
    manifest = build_manifest(EXAMPLE, "myapp", "1.1")
    participant.http("POST", f"{SERVER}/sign/start", {"manifest": manifest})
    run_threads([
        lambda: participant.approve(SERVER, 1, keys, None, auto_yes=True),
        lambda: participant.approve(SERVER, 2, keys, None, auto_yes=True, evil=True),
    ])
    result = participant.wait_for(f"{SERVER}/sign/result")
    assert not result["ok"] and result["culprit"] == 2


def test_coordinator_rejects_bad_input(app):
    c = app.test_client()
    assert c.post("/dkg/round1", json={"id": 9, "commitments": [], "proof": None}).status_code == 400
    assert c.post("/dkg/round1", json={"id": 1, "commitments": ["00" * 32], "proof": None}).status_code == 400
    assert c.post("/sign/commit", json={"id": 1, "D": "00", "E": "00"}).status_code == 409  # no session
    assert c.post("/sign/share", json={"id": 1, "z": "00" * 32}).status_code == 403
