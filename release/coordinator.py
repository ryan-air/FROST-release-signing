"""Coordinator: an untrusted relay for DKG and signing (localhost HTTP).

It never holds a secret share. It can refuse to cooperate (liveness), but it
cannot forge: it only sees public commitments, encrypted DKG shares, and
signature shares, each of which it verifies.
"""

from __future__ import annotations

import threading

from flask import Flask, jsonify, request

from frost.ed25519 import IDENTITY
from frost.dealer import PublicKeyPackage
from frost.shamir import public_share_from_commitments
from frost.ciphersuite import serialize_element, serialize_scalar
from frost.ed25519 import L, base_mul
from frost.shamir import derive_interpolating_value
from frost.signing import (
    InvalidSignatureShare, aggregate, compute_binding_factors, compute_challenge,
    compute_group_commitment, verify_signature_share,
)
from release.manifest import manifest_message
from release.store import (
    commitment_from_json, pkg_from_json, pkg_to_json, round1_from_json, unsc,
)


def signing_trace(cms, msg: bytes, shares: dict[int, int], pkg: PublicKeyPackage) -> dict:
    """Public values of one FROST signing run, for display. Nothing here is secret:
    D_i, E_i and z_i are sent to the coordinator anyway; rho, lambda, R and c are
    computable by anyone who sees them."""
    Y = pkg.group_public_key
    rho = compute_binding_factors(Y, cms, msg)
    R = compute_group_commitment(cms, rho)
    c = compute_challenge(R, Y, msg)
    ids = sorted(x.identifier for x in cms)
    hx = lambda p: serialize_element(p).hex()
    sx = lambda k: serialize_scalar(k).hex()
    signers = []
    for x in sorted(cms, key=lambda x: x.identifier):
        i = x.identifier
        signers.append({
            "id": i, "D": hx(x.hiding), "E": hx(x.binding), "rho": sx(rho[i]),
            "lambda": sx(derive_interpolating_value(ids, i)), "z": sx(shares[i]),
            "share_ok": verify_signature_share(i, pkg.public_shares[i], shares[i], cms, pkg, msg),
        })
    z = sum(shares.values()) % L
    return {"signers": signers, "R": hx(R), "c": sx(c), "z": sx(z), "Y": hx(Y),
            "equation_ok": base_mul(z) == R + Y * c}


def create_app(threshold: int, n: int, group: PublicKeyPackage | None = None) -> Flask:
    app = Flask(__name__)
    lock = threading.Lock()
    S: dict = {}

    def reset_dkg():
        S["r1"] = {}         # id -> round-1 json (incl. channel public key)
        S["r2"] = {}         # recipient -> {sender: encrypted box}

    def reset_sign():
        S["session"] = None  # {"id", "manifest", "msg", "source"}
        S["commits"] = {}    # id -> commitment json (first `threshold` win)
        S["shares"] = {}     # id -> z hex
        S["result"] = None
        S["declined"] = []   # ids that declined this request

    S["session_counter"] = 0
    reset_dkg()
    reset_sign()
    S["group"] = group

    def wait():
        return jsonify({"status": "waiting"}), 202

    def reject(reason: str, code: int = 400):
        return jsonify({"accepted": False, "reason": reason}), code

    def valid_id(pid) -> bool:
        return isinstance(pid, int) and 1 <= pid <= n

    @app.get("/status")
    def status():
        return jsonify({"threshold": threshold, "n": n, "have_group": S["group"] is not None,
                        "dkg_round1": sorted(S["r1"]), "signing": S["session"] is not None})

    # --- DKG -------------------------------------------------------------
    @app.post("/dkg/round1")
    def dkg_round1():
        d = request.get_json()
        if not valid_id(d.get("id")):
            return reject("unknown participant id")
        try:
            pkg = round1_from_json(d)  # validates point encodings
        except (KeyError, ValueError) as e:
            return reject(f"malformed round-1 package: {e}")
        if len(pkg.commitments) != threshold:
            return reject("wrong number of commitments")
        with lock:
            if d["id"] in S["r1"]:
                return reject("round-1 package already submitted", 409)
            S["r1"][d["id"]] = d
            if len(S["r1"]) == n:
                # The group key and public shares follow from public commitments alone.
                pkgs = [round1_from_json(x) for x in S["r1"].values()]
                gpk = IDENTITY
                for p in pkgs:
                    gpk = gpk + p.commitments[0]
                shares = {}
                for k in range(1, n + 1):
                    Yk = IDENTITY
                    for p in pkgs:
                        Yk = Yk + public_share_from_commitments(k, p.commitments)
                    shares[k] = Yk
                S["group"] = PublicKeyPackage(gpk, shares, threshold)
        return jsonify({"ok": True})

    @app.get("/dkg/round1")
    def dkg_round1_all():
        if len(S["r1"]) < n:
            return wait()
        return jsonify({"packages": list(S["r1"].values())})

    @app.post("/dkg/round2")
    def dkg_round2():
        d = request.get_json()
        sender = d.get("from")
        if not valid_id(sender) or sender not in S["r1"]:
            return reject("unknown sender")
        recipients = {int(to) for to in d.get("boxes", {})}
        if recipients != set(range(1, n + 1)) - {sender}:
            return reject("must send exactly one encrypted share to every other participant")
        with lock:
            for to, box in d["boxes"].items():
                S["r2"].setdefault(int(to), {})[sender] = box
        return jsonify({"ok": True})

    @app.get("/dkg/round2/<int:pid>")
    def dkg_round2_for(pid: int):
        boxes = S["r2"].get(pid, {})
        if len(boxes) < n - 1:
            return wait()
        return jsonify({"boxes": {str(k): v for k, v in boxes.items()}})

    @app.get("/group")
    def get_group():
        if S["group"] is None:
            return wait()
        return jsonify(pkg_to_json(S["group"]))

    @app.get("/dkg/status")
    def dkg_status():
        return jsonify({
            "round1": sorted(S["r1"]),
            "round2_senders": sorted({s for boxes in S["r2"].values() for s in boxes}),
            "group_public_key": None if S["group"] is None else S["group"].group_public_key.encode().hex(),
        })

    @app.post("/dkg/reset")
    def dkg_reset():
        with lock:
            reset_dkg()
        return jsonify({"ok": True})

    # --- signing ---------------------------------------------------------
    @app.post("/sign/start")
    def sign_start():
        d = request.get_json()
        with lock:
            if S["group"] is None and d.get("group"):
                S["group"] = pkg_from_json(d["group"])
            reset_sign()
            S["session_counter"] += 1
            S["session"] = {"id": S["session_counter"], "manifest": d["manifest"],
                            "msg": manifest_message(d["manifest"]).hex(), "source": d.get("source")}
        return jsonify({"ok": True})

    @app.get("/sign/session")
    def sign_session():
        if S["session"] is None:
            return wait()
        return jsonify(S["session"])

    @app.post("/sign/commit")
    def sign_commit():
        d = request.get_json()
        if S["session"] is None:
            return reject("no signing session", 409)
        if not valid_id(d.get("id")):
            return reject("unknown participant id")
        try:
            commitment_from_json(d)  # validates point encodings
        except (KeyError, ValueError) as e:
            return reject(f"malformed commitment: {e}")
        if "session" in d and d["session"] != S["session"]["id"]:
            return reject("stale signing request", 409)
        with lock:
            if d["id"] in S["commits"]:
                return reject("already committed", 409)
            if len(S["commits"]) >= threshold:
                return reject("enough signers already", 409)
            S["commits"][d["id"]] = d
        return jsonify({"accepted": True})

    @app.get("/sign/package")
    def sign_package():
        if len(S["commits"]) < threshold:
            return wait()
        return jsonify({"session": S["session"]["id"], "msg": S["session"]["msg"],
                        "commitments": list(S["commits"].values())})

    @app.post("/sign/share")
    def sign_share():
        d = request.get_json()
        pid = d.get("id")
        if pid not in S["commits"] or len(S["commits"]) < threshold:
            return reject("not in the signer set", 403)
        try:
            unsc(d["z"])
        except (KeyError, ValueError) as e:
            return reject(f"malformed share: {e}")
        with lock:
            if pid in S["shares"]:
                return reject("share already submitted", 409)
            S["shares"][pid] = d["z"]
            if len(S["shares"]) == len(S["commits"]) and S["result"] is None:
                cms = [commitment_from_json(c) for c in S["commits"].values()]
                msg = bytes.fromhex(S["session"]["msg"])
                shares = {i: unsc(z) for i, z in S["shares"].items()}
                trace = signing_trace(cms, msg, shares, S["group"])
                try:
                    sig = aggregate(cms, msg, shares, S["group"])
                    S["result"] = {"ok": True, "signature": sig.hex(), "signers": sorted(shares), "trace": trace}
                except InvalidSignatureShare as e:
                    S["result"] = {"ok": False, "culprit": e.identifier, "error": str(e), "trace": trace}
        return jsonify({"ok": True})

    @app.post("/sign/reset")
    def sign_reset():
        with lock:
            reset_sign()
        return jsonify({"ok": True})

    @app.post("/sign/decline")
    def sign_decline():
        d = request.get_json()
        if S["session"] is None or not valid_id(d.get("id")):
            return reject("no such request or participant")
        with lock:
            if d["id"] not in S["declined"] and d["id"] not in S["commits"]:
                S["declined"].append(d["id"])
        return jsonify({"ok": True})

    @app.get("/sign/status")
    def sign_status():
        return jsonify({
            "threshold": threshold, "n": n,
            "session": S["session"],
            "approved": sorted(S["commits"]),
            # round-1 commitments are public: (D_i, E_i) per approving signer
            "commitments": {str(i): {"D": c["D"], "E": c["E"]} for i, c in sorted(S["commits"].items())},
            "shares": sorted(S["shares"]),
            "declined": sorted(S["declined"]),
            "result": S["result"],
        })

    @app.get("/sign/result")
    def sign_result():
        if S["result"] is None:
            return wait()
        return jsonify(S["result"])

    return app
