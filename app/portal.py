"""Release console: python -m app.portal

The release manager's view. It holds no key material. It asks the coordinator for
signatures, publishes signed bundles to a download mirror, and verifies downloads
with a stock Ed25519 verifier. The Attacker tab works on real files on disk.
"""

from __future__ import annotations

import argparse
import json
import logging
import shutil
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from flask import Flask, jsonify, request

from app import common
from attacks import nonce_reuse, rogue_key
from frost.ed25519 import L
from frost.schnorr import verify as own_verify
from frost.signing import compute_binding_factors, compute_challenge, compute_group_commitment, commit
from release import participant
from release.interop import public_key_pem, verify_with_stock_tool
from release.manifest import build_manifest, check_release, file_digests, manifest_message, merkle_root
from release.store import load_key_share, pkg_from_json


def create_portal_app(coordinator: str, maintainers: dict[int, str]) -> Flask:
    app = Flask(__name__, static_folder=None)
    common.silence_terminal_output()
    saved_sessions: set[int] = set()

    def coord(method, path, body=None):
        try:
            return participant.http(method, f"{coordinator}{path}", body)
        except Exception:
            return None, None

    def bundle_name(m):
        return f"{m['name']}-{m['version']}"

    def save_bundle(session, result) -> None:
        """Write the signed bundle and publish a copy to the download mirror."""
        m = session["manifest"]
        code, group = coord("GET", "/group")
        if code != 200:
            return
        pkg = pkg_from_json(group)
        out = common.out_dir() / bundle_name(m)
        if out.exists():
            shutil.rmtree(out)
        src = common.safe_child(common.RELEASES, session["source"])
        shutil.copytree(src, out / "files")
        (out / "manifest.json").write_text(json.dumps(m, indent=2) + "\n")
        (out / "release.sig").write_bytes(bytes.fromhex(result["signature"]))
        (out / "group_public_key.pem").write_bytes(public_key_pem(pkg.group_public_key.encode()))
        (out / "signers.json").write_text(json.dumps({"signers": result["signers"]}) + "\n")
        mirror = common.mirror_dir() / bundle_name(m)
        if mirror.exists():
            shutil.rmtree(mirror)
        shutil.copytree(out, mirror)

    def list_bundles(base: Path):
        if not base.exists():
            return []
        return sorted(d.name for d in base.iterdir() if (d / "release.sig").exists())

    @app.get("/")
    def index():
        return common.serve_page("stage.html")

    @app.get("/console")
    def console_page():
        return common.serve_page("portal.html")

    @app.get("/app.css")
    def css():
        return common.serve_page("app.css")

    @app.get("/api/state")
    def state():
        code, dkg = coord("GET", "/dkg/status")
        _, sign = coord("GET", "/sign/status")
        if sign and sign.get("result") and sign["result"].get("ok") and sign["session"]["id"] not in saved_sessions:
            saved_sessions.add(sign["session"]["id"])
            save_bundle(sign["session"], sign["result"])
        ms = {}
        for i, url in maintainers.items():
            c, body = (None, None)
            try:
                c, body = participant.http("GET", f"{url}/api/state")
            except Exception:
                pass
            body = body or {}
            ms[i] = {"url": url, "online": c == 200, **body,
                     "has_key": bool(body.get("key")), "log": (body.get("log") or [])[-4:]}
        return jsonify({
            "coordinator_online": code == 200,
            "threshold": common.THRESHOLD, "n": common.N,
            "dkg": dkg, "sign": sign, "maintainers": ms,
            "sources": common.release_sources(),
            "signed": list_bundles(common.out_dir()),
            "mirror": list_bundles(common.mirror_dir()),
            "paths": {"keys": common.rel(common.keys_dir()), "signed": common.rel(common.out_dir()),
                      "mirror": common.rel(common.mirror_dir()), "releases": common.rel(common.RELEASES)},
        })

    @app.post("/api/ceremony")
    def ceremony():
        code, _ = coord("POST", "/dkg/reset")
        return jsonify({"ok": code == 200})

    @app.post("/api/request")
    def request_signatures():
        d = request.get_json(silent=True) or {}
        source, version = d.get("source", ""), (d.get("version") or "").strip()
        if not version:
            return jsonify({"ok": False, "error": "enter a version"}), 400
        try:
            src = common.safe_child(common.RELEASES, source)
        except ValueError:
            return jsonify({"ok": False, "error": "bad source"}), 400
        manifest = build_manifest(src, source, version)
        code, _ = coord("POST", "/sign/start", {"manifest": manifest, "source": source})
        return jsonify({"ok": code == 200, "manifest": manifest})

    def bundle(name: str) -> Path:
        return common.safe_child(common.mirror_dir(), name)

    @app.post("/api/verify")
    def verify_download():
        name = (request.get_json(silent=True) or {}).get("release", "")
        b = bundle(name)
        manifest = json.loads((b / "manifest.json").read_text())
        sig = (b / "release.sig").read_bytes()
        pk = serialization.load_pem_public_key((b / "group_public_key.pem").read_bytes())
        pk_bytes = pk.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
        files_ok, changed = check_release(b / "files", manifest)
        digests = file_digests(b / "files")
        sig_ok, tool, cmd = verify_with_stock_tool(pk_bytes, manifest_message(manifest), sig)
        signers = json.loads((b / "signers.json").read_text())["signers"] if (b / "signers.json").exists() else []
        return jsonify({
            "release": name, "path": common.rel(b),
            "files": [{"path": p, "ok": p not in changed} for p in manifest["files"]],
            "changed": changed,
            "signed_root": manifest["merkle_root"], "recomputed_root": merkle_root(digests).hex(),
            "files_ok": files_ok, "signature_ok": sig_ok, "tool": tool, "command": cmd,
            "signers": signers, "ok": files_ok and sig_ok,
        })

    @app.post("/api/tamper")
    def tamper():
        d = request.get_json(silent=True) or {}
        b = bundle(d.get("release", ""))
        files = sorted(p for p in (b / "files").rglob("*") if p.is_file())
        # Prefer a one-word change the audience can read; otherwise append a line.
        target = next((p for p in files if "Hello" in p.read_text(errors="ignore")), files[0])
        text = target.read_text()
        if "Hello" in text:
            target.write_text(text.replace("Hello", "Hacked", 1))
            change = '"Hello" → "Hacked"'
        else:
            target.write_text(text + "\n# injected\n")
            change = "appended one line"
        name = target.relative_to(b / "files").as_posix()
        return jsonify({"ok": True, "file": common.rel(target), "path": name, "change": change})

    @app.post("/api/restore")
    def restore():
        name = (request.get_json(silent=True) or {}).get("release", "")
        src = common.safe_child(common.out_dir(), name)
        dst = bundle(name)
        shutil.rmtree(dst, ignore_errors=True)
        shutil.copytree(src, dst)
        return jsonify({"ok": True})

    # --- one-window presenter: drive the maintainer processes ----------------
    PROXY = {("GET", "state"), ("GET", "file"), ("POST", "approve"), ("POST", "decline"),
             ("POST", "compromise"), ("POST", "dkg")}

    @app.route("/api/m/<int:mid>/<action>", methods=["GET", "POST"])
    def proxy(mid, action):
        if mid not in maintainers or (request.method, action) not in PROXY:
            return jsonify({"ok": False, "error": "unknown maintainer or action"}), 404
        path = f"/api/{action}"
        if request.method == "GET" and request.query_string:
            path += "?" + request.query_string.decode()
        try:
            code, body = participant.http(request.method, maintainers[mid] + path,
                                          request.get_json(silent=True) if request.method == "POST" else None)
        except Exception:
            return jsonify({"ok": False, "error": f"maintainer {mid} is offline"}), 502
        return jsonify(body or {}), code or 502

    @app.post("/api/demo/ceremony")
    def demo_ceremony():
        """Open a new key ceremony and have every maintainer process join it."""
        code, _ = coord("POST", "/dkg/reset")
        if code != 200:
            return jsonify({"ok": False, "error": "coordinator offline"}), 502
        # Old requests and bundles were signed by the key being replaced.
        coord("POST", "/sign/reset")
        for d in (common.out_dir(), common.mirror_dir()):
            shutil.rmtree(d, ignore_errors=True)
        joined = []
        for i, url in maintainers.items():
            try:
                c, _ = participant.http("POST", f"{url}/api/dkg")
                if c == 200:
                    joined.append(i)
            except Exception:
                pass
        return jsonify({"ok": len(joined) == len(maintainers), "joined": joined})

    @app.post("/api/demo/reset")
    def demo_reset():
        """Back to the start: no keys, no requests, no bundles, nobody compromised."""
        coord("POST", "/sign/reset")
        coord("POST", "/dkg/reset")
        for url in maintainers.values():
            try:
                participant.http("POST", f"{url}/api/reset")
            except Exception:
                pass
        for d in (common.keys_dir(), common.out_dir(), common.mirror_dir()):
            shutil.rmtree(d, ignore_errors=True)
        common.keys_dir().mkdir(parents=True, exist_ok=True)
        saved_sessions.clear()
        return jsonify({"ok": True})

    # --- attacker workbench ------------------------------------------------
    @app.post("/api/attack/stolen")
    def stolen():
        mid = int((request.get_json(silent=True) or {}).get("maintainer", 2))
        path = common.keys_dir() / f"maintainer{mid}" / "share.json"
        if not path.exists():
            return jsonify({"ok": False, "error": f"{common.rel(path)} does not exist yet"}), 404
        ks, pkg = load_key_share(common.keys_dir(), mid)
        evil = build_manifest(common.RELEASES / common.release_sources()[0], "malware", "6.6.6")
        msg = manifest_message(evil)
        # Best a lone share can do: act as a one-signer "group" (Lagrange coefficient 1).
        n = commit(ks)
        cm = [n.commitment]
        rho = compute_binding_factors(pkg.group_public_key, cm, msg)
        R = compute_group_commitment(cm, rho)
        c = compute_challenge(R, pkg.group_public_key, msg)
        d_, e_ = n.consume()
        z = (d_ + e_ * rho[mid] + ks.secret_share * c) % L
        sig = R.encode() + z.to_bytes(32, "little")
        ok_tool, tool, cmd = verify_with_stock_tool(pkg.group_public_key.encode(), msg, sig)
        return jsonify({
            "ok": True, "file": common.rel(path), "file_contents": path.read_text(),
            "forged_release": f"{evil['name']} {evil['version']}",
            "signature": sig.hex(), "accepted": ok_tool or own_verify(pkg.group_public_key, msg, sig),
            "tool": tool, "command": cmd,
        })

    @app.post("/api/attack/nonce")
    def attack_nonce():
        return jsonify(nonce_reuse.run())

    @app.post("/api/attack/rogue")
    def attack_rogue():
        return jsonify(rogue_key.run())

    return app


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=common.PORTAL_PORT)
    ap.add_argument("--coordinator", default=f"http://127.0.0.1:{common.COORDINATOR_PORT}")
    args = ap.parse_args(argv)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    maintainers = {i: f"http://127.0.0.1:{p}" for i, p in common.MAINTAINER_PORTS.items()}
    create_portal_app(args.coordinator, maintainers).run(port=args.port, threaded=True)


if __name__ == "__main__":
    main()
