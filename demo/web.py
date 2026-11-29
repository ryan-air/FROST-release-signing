"""Visual stage demo: python -m demo.web   (opens http://127.0.0.1:8500)

A single local page. Every button calls this server, which runs the real
FROST code and returns the values the page animates. Works fully offline.
"""

from __future__ import annotations

import argparse
import io
import logging
import threading
import webbrowser
from pathlib import Path

from flask import Flask, jsonify, request, send_from_directory
from rich.console import Console

from attacks import malicious_signer, nonce_reuse, rogue_key, single_share, tampered_release
from demo import ui
from frost.dkg import DKGParticipant
from frost.ciphersuite import serialize_scalar
from frost.schnorr import verify
from frost.signing import (
    aggregate, commit, compute_binding_factors, compute_group_commitment, sign,
)
from release.interop import verify_with_stock_tool
from release.manifest import build_manifest, manifest_message

STATIC = Path(__file__).resolve().parent / "static"
EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "myapp"


def hx(b: bytes | int) -> str:
    return (serialize_scalar(b) if isinstance(b, int) else b).hex()


def create_app() -> Flask:
    app = Flask(__name__, static_folder=None)
    state: dict = {}
    lock = threading.Lock()

    # Keep the attack scripts' terminal output out of the server log.
    ui.console = Console(file=io.StringIO())
    ui.PAUSE = False

    def keys():
        if "ks" not in state:
            do_dkg()
        return state["ks"], state["pkg"]

    def do_dkg() -> dict:
        parts = [DKGParticipant(i, 2, 3) for i in (1, 2, 3)]
        r1 = {p.identifier: p.round1() for p in parts}
        out = {p.identifier: p.round2(r1) for p in parts}
        results = [p.finalize({s: out[s][p.identifier] for s in out if s != p.identifier}) for p in parts]
        state["ks"] = [ks for ks, _ in results]
        state["pkg"] = results[0][1]
        return {
            "maintainers": [
                {"id": ks.identifier,
                 "commitment": hx(r1[ks.identifier].commitments[0].encode()),
                 "proof_R": hx(r1[ks.identifier].proof.R.encode()),
                 "share": hx(ks.secret_share),
                 "public_share": hx(ks.public_share.encode())}
                for ks in state["ks"]
            ],
            "group_public_key": hx(state["pkg"].group_public_key.encode()),
        }

    @app.get("/")
    def index():
        return send_from_directory(STATIC, "index.html")

    @app.post("/api/dkg")
    def api_dkg():
        with lock:
            return jsonify(do_dkg())

    @app.post("/api/sign")
    def api_sign():
        signer_ids = sorted(set((request.get_json(silent=True) or {}).get("signers", [1, 3])))
        with lock:
            ks_all, pkg = keys()
            manifest = build_manifest(EXAMPLE, "myapp", "1.0")
            msg = manifest_message(manifest)
            if len(signer_ids) < pkg.threshold:
                return jsonify({"ok": False, "error": f"need {pkg.threshold} signers, got {len(signer_ids)}",
                                "manifest": manifest})
            signers = [k for k in ks_all if k.identifier in signer_ids]
            nonces = {k.identifier: commit(k) for k in signers}
            cm = [n.commitment for n in nonces.values()]
            rho = compute_binding_factors(pkg.group_public_key, cm, msg)
            R = compute_group_commitment(cm, rho)
            shares = {k.identifier: sign(k, nonces[k.identifier], msg, cm) for k in signers}
            sig = aggregate(cm, msg, shares, pkg)
            ok_tool, tool, cmd = verify_with_stock_tool(pkg.group_public_key.encode(), msg, sig)
            return jsonify({
                "ok": True,
                "manifest": manifest,
                "signers": [
                    {"id": c.identifier, "D": hx(c.hiding.encode()), "E": hx(c.binding.encode()),
                     "rho": hx(rho[c.identifier]), "z": hx(shares[c.identifier])}
                    for c in cm
                ],
                "R": hx(R.encode()),
                "signature": sig.hex(),
                "own_verify": verify(pkg.group_public_key, msg, sig),
                "stock_verify": {"ok": ok_tool, "tool": tool, "command": cmd},
            })

    @app.post("/api/attack/<name>")
    def api_attack(name: str):
        with lock:
            if name == "nonce":
                return jsonify(nonce_reuse.run())
            if name == "rogue":
                return jsonify(rogue_key.run())
            ks, pkg = keys()
            if name == "stolen":
                return jsonify(single_share.run(ks, pkg))
            if name == "cheater":
                return jsonify(malicious_signer.run(ks, pkg))
            if name == "tamper":
                return jsonify(tampered_release.run(ks, pkg))
        return jsonify({"error": "unknown attack"}), 404

    @app.post("/api/reset")
    def api_reset():
        with lock:
            state.clear()
        return jsonify({"ok": True})

    return app


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8500)
    ap.add_argument("--no-browser", action="store_true")
    args = ap.parse_args()
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    url = f"http://127.0.0.1:{args.port}"
    print(f"Visual demo running at {url}  (Ctrl+C to stop)")
    if not args.no_browser:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    create_app().run(port=args.port, threaded=True)


if __name__ == "__main__":
    main()
