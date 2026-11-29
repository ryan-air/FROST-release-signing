"""The visual demo's API runs the real protocol and returns what the page animates."""

import pytest

from demo.web import create_app


@pytest.fixture
def client():
    return create_app().test_client()


def test_page_is_served(client):
    r = client.get("/")
    assert r.status_code == 200 and b"No Single Point of Compromise" in r.data


def test_dkg_then_sign(client):
    dkg = client.post("/api/dkg").get_json()
    assert len(dkg["maintainers"]) == 3 and len(dkg["group_public_key"]) == 64
    r = client.post("/api/sign", json={"signers": [2, 3]}).get_json()
    assert r["ok"] and r["own_verify"] and r["stock_verify"]["ok"]
    assert [s["id"] for s in r["signers"]] == [2, 3] and len(r["signature"]) == 128


def test_single_signer_is_refused(client):
    r = client.post("/api/sign", json={"signers": [1]}).get_json()
    assert r["ok"] is False and "need 2 signers" in r["error"]


@pytest.mark.parametrize("name,check", [
    ("nonce", lambda r: r["recovered"] and r["forgery_valid"] and r["frost_refused_reuse"]),
    ("stolen", lambda r: r["forgery_valid"] is False and len(r["candidates"]) == 3),
    ("cheater", lambda r: r["culprit"] == 3 and r["valid_without_checks"] is False),
    ("rogue", lambda r: r["naive_hijacked"] and r["fixed_rejected"] == 3),
    ("tamper", lambda r: r["before"] and not r["after"] and r["changed"] == ["bin/myapp.py"]),
])
def test_attack_endpoints(client, name, check):
    assert check(client.post(f"/api/attack/{name}").get_json())
