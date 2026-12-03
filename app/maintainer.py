"""One maintainer's machine: python -m app.maintainer --id 2

Its own process, its own window, its own key file (workspace/keys/maintainer2/share.json).
It never sees another maintainer's share and talks to others only through the coordinator.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import threading
import time

from flask import Flask, jsonify, request

from app import common
from release import participant
from release.manifest import check_release
from release.store import load_key_share

ACCENTS = {1: "#58a6ff", 2: "#39c5cf", 3: "#bc8cff"}


def create_maintainer_app(identifier: int, coordinator: str) -> Flask:
    app = Flask(__name__, static_folder=None)
    common.silence_terminal_output()
    lock = threading.Lock()
    S = {
        "compromised": False,
        "dkg_running": False,
        "busy": False,           # an approval is in progress
        "log": [],               # (time, text, kind)
        "decisions": {},         # session id -> "approved" | "declined" | "refused"
        "outcomes": {},          # session id -> result dict
    }

    def log(text: str, kind: str = "") -> None:
        with lock:
            S["log"].append((time.strftime("%H:%M:%S"), text, kind))
            S["log"] = S["log"][-60:]

    def share_file():
        return common.keys_dir() / f"maintainer{identifier}" / "share.json"

    def key_info():
        if not (share_file().exists() and (common.keys_dir() / "group.json").exists()):
            return None
        try:
            ks, pkg = load_key_share(common.keys_dir(), identifier)
        except Exception:
            return None
        share_hex = ks.secret_share.to_bytes(32, "little").hex()
        return {
            "share_preview": share_hex[:8] + "•" * 16,
            "share_fingerprint": hashlib.sha256(bytes.fromhex(share_hex)).hexdigest()[:12],
            "public_share": ks.public_share.encode().hex(),
            "group_public_key": pkg.group_public_key.encode().hex(),
            "file": common.rel(share_file()),
        }

    def coordinator_status():
        try:
            code, body = participant.http("GET", f"{coordinator}/sign/status")
            return body if code == 200 else None
        except Exception:
            return None

    def source_dir(session):
        src = (session or {}).get("source")
        if not src:
            return None
        try:
            d = common.safe_child(common.RELEASES, src)
            return d if d.is_dir() else None
        except ValueError:
            return None

    @app.get("/")
    def index():
        return common.serve_page("maintainer.html")

    @app.get("/app.css")
    def css():
        return common.serve_page("app.css")

    @app.get("/api/ping")
    def ping():
        return jsonify({"id": identifier, "has_key": key_info() is not None, "compromised": S["compromised"]})

    @app.get("/api/state")
    def state():
        st = coordinator_status()
        req = None
        if st and st.get("session"):
            sess = st["session"]
            sid = sess["id"]
            local = source_dir(sess)
            matches, changed = (None, [])
            if local is not None:
                matches, changed = check_release(local, sess["manifest"])
            req = {
                "id": sid,
                "manifest": sess["manifest"],
                "source": sess.get("source"),
                "local_copy": common.rel(local) if local else None,
                "matches_local": matches,
                "changed": changed,
                "approved": st["approved"], "declined": st["declined"],
                "threshold": st["threshold"],
                "result": st["result"],
                "my_decision": S["decisions"].get(sid),
            }
        return jsonify({
            "id": identifier, "accent": ACCENTS.get(identifier, "#58a6ff"),
            "port": common.MAINTAINER_PORTS.get(identifier),
            "coordinator_online": st is not None,
            "key": key_info(),
            "compromised": S["compromised"],
            "dkg_running": S["dkg_running"], "busy": S["busy"],
            "request": req,
            "log": S["log"],
        })

    @app.post("/api/dkg")
    def start_dkg():
        if S["dkg_running"]:
            return jsonify({"ok": False, "error": "already running"}), 409

        def run():
            S["dkg_running"] = True
            log("Joined key ceremony")
            try:
                participant.run_dkg(coordinator, identifier, common.THRESHOLD, common.N, common.keys_dir(),
                                    on_step=log)
                log("Key ceremony complete: I hold one share; the full key exists nowhere", "good")
            except Exception as e:
                log(f"Key ceremony failed: {e}", "bad")
            finally:
                S["dkg_running"] = False

        threading.Thread(target=run, daemon=True).start()
        return jsonify({"ok": True})

    @app.post("/api/approve")
    def approve():
        st = coordinator_status()
        if not st or not st.get("session"):
            return jsonify({"ok": False, "error": "no signing request"}), 409
        if key_info() is None:
            return jsonify({"ok": False, "error": "no key share yet"}), 409
        if S["busy"]:
            return jsonify({"ok": False, "error": "busy"}), 409
        sess = st["session"]
        sid = sess["id"]
        S["decisions"][sid] = "approved"

        def run():
            S["busy"] = True
            m = sess["manifest"]
            log(f"Approved {m['name']} {m['version']}" + (" (COMPROMISED machine)" if S["compromised"] else ""))
            try:
                result = participant.approve(coordinator, identifier, common.keys_dir(), source_dir(sess),
                                             auto_yes=True, evil=S["compromised"], on_step=log)
                if result is None:
                    S["decisions"][sid] = "refused"
                else:
                    S["outcomes"][sid] = result
            except Exception as e:
                log(f"Approval failed: {e}", "bad")
            finally:
                S["busy"] = False

        threading.Thread(target=run, daemon=True).start()
        return jsonify({"ok": True})

    @app.post("/api/decline")
    def decline():
        st = coordinator_status()
        if not st or not st.get("session"):
            return jsonify({"ok": False}), 409
        sid = st["session"]["id"]
        participant.http("POST", f"{coordinator}/sign/decline", {"id": identifier})
        S["decisions"][sid] = "declined"
        log(f"Declined {st['session']['manifest']['name']} {st['session']['manifest']['version']}")
        return jsonify({"ok": True})

    @app.post("/api/compromise")
    def compromise():
        S["compromised"] = bool((request.get_json(silent=True) or {}).get("on"))
        log("Machine marked COMPROMISED: will send a bad signature share" if S["compromised"]
            else "Machine restored to normal", "bad" if S["compromised"] else "")
        return jsonify({"ok": True})

    @app.post("/api/reset")
    def reset():
        with lock:
            S.update(compromised=False, log=[], decisions={}, outcomes={})
        return jsonify({"ok": True})

    @app.get("/api/file")
    def view_file():
        st = coordinator_status()
        d = source_dir(st["session"]) if st and st.get("session") else None
        if d is None:
            return jsonify({"error": "no release to review"}), 404
        try:
            p = common.safe_child(d, request.args.get("path", ""))
            return jsonify({"path": request.args.get("path"), "content": p.read_text(errors="replace")[:20000]})
        except (ValueError, OSError) as e:
            return jsonify({"error": str(e)}), 400

    return app


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--id", type=int, required=True)
    ap.add_argument("--port", type=int)
    ap.add_argument("--coordinator", default=f"http://127.0.0.1:{common.COORDINATOR_PORT}")
    args = ap.parse_args(argv)
    logging.getLogger("werkzeug").setLevel(logging.ERROR)
    port = args.port or common.MAINTAINER_PORTS[args.id]
    create_maintainer_app(args.id, args.coordinator).run(port=port, threaded=True)


if __name__ == "__main__":
    main()
