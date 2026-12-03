"""Start the whole system: python -m app

  coordinator            http://127.0.0.1:8400   untrusted relay (no keys)
  presenter window       http://127.0.0.1:8500   one window driving everything
  release console        http://127.0.0.1:8500/console   release manager (no keys)
  maintainer 1 / 2 / 3   http://127.0.0.1:8501-8503   one process and one key file each

Ctrl+C stops everything. Keys, signed bundles and the download mirror live in workspace/.
"""

from __future__ import annotations

import argparse
import signal
import socket
import subprocess
import sys
import time
import webbrowser

from app import common


def port_open(port: int) -> bool:
    with socket.socket() as s:
        s.settimeout(0.2)
        return s.connect_ex(("127.0.0.1", port)) == 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--no-browser", action="store_true")
    ap.add_argument("--fresh", action="store_true", help="delete workspace/ (keys, bundles, mirror) first")
    args = ap.parse_args(argv)

    busy = [p for p in [common.COORDINATOR_PORT, common.PORTAL_PORT, *common.MAINTAINER_PORTS.values()] if port_open(p)]
    if busy:
        sys.exit(f"Ports already in use: {busy}. Is the app already running?")

    if args.fresh and common.WORKSPACE.exists():
        import shutil
        shutil.rmtree(common.WORKSPACE)
    common.keys_dir().mkdir(parents=True, exist_ok=True)

    py = sys.executable
    coord_cmd = [py, "-m", "release.cli", "--keys", str(common.keys_dir()), "coordinator",
                 "--threshold", str(common.THRESHOLD), "-n", str(common.N), "--port", str(common.COORDINATOR_PORT)]
    if (common.keys_dir() / "group.json").exists():
        coord_cmd.append("--load-group")
    procs = {"coordinator": coord_cmd, "console": [py, "-m", "app.portal"]}
    for i in common.MAINTAINER_PORTS:
        procs[f"maintainer {i}"] = [py, "-m", "app.maintainer", "--id", str(i)]

    running = {}
    for name, cmd in procs.items():
        running[name] = subprocess.Popen(cmd, cwd=common.ROOT, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    ports = [common.COORDINATOR_PORT, common.PORTAL_PORT, *common.MAINTAINER_PORTS.values()]
    deadline = time.time() + 15
    while time.time() < deadline and not all(port_open(p) for p in ports):
        time.sleep(0.2)
    if not all(port_open(p) for p in ports):
        for name, p in running.items():
            if p.poll() is not None:
                print(f"{name} exited:\n{p.stderr.read().decode()}")
            p.terminate()
        sys.exit("Failed to start all processes.")

    print("frost release signing: all processes running")
    print(f"  presenter window  http://127.0.0.1:{common.PORTAL_PORT}   (open this one)")
    print(f"  release console   http://127.0.0.1:{common.PORTAL_PORT}/console")
    for i, p in common.MAINTAINER_PORTS.items():
        print(f"  maintainer {i}      http://127.0.0.1:{p}   (its own process and key file)")
    print(f"  coordinator       http://127.0.0.1:{common.COORDINATOR_PORT}  (API only)")
    print(f"  workspace         {common.rel(common.WORKSPACE)}/")
    print("Ctrl+C to stop.")

    if not args.no_browser:
        webbrowser.open_new(f"http://127.0.0.1:{common.PORTAL_PORT}")

    def stop(*_):
        for p in running.values():
            p.terminate()
        for p in running.values():
            try:
                p.wait(timeout=3)
            except subprocess.TimeoutExpired:
                p.kill()
        print("\nstopped.")
        sys.exit(0)

    signal.signal(signal.SIGINT, stop)
    signal.signal(signal.SIGTERM, stop)
    while True:
        for name, p in running.items():
            if p.poll() is not None:
                print(f"{name} stopped unexpectedly:\n{p.stderr.read().decode()[-2000:]}")
                stop()
        time.sleep(1)


if __name__ == "__main__":
    main()
