"""Stage demo.

  python -m demo.demo                 pause between scenes (talk mode, default)
  python -m demo.demo --pause step    pause after every step (slow walkthrough)
  python -m demo.demo --pause none    run straight through
  python -m demo.demo --only 6        run one scene

Runs fully offline, in one process. For the three-terminal version see README.
"""

from __future__ import annotations

import argparse
from pathlib import Path

from attacks import malicious_signer, nonce_reuse, rogue_key, single_share, tampered_release
from demo import ui
from frost.dkg import DKGParticipant
from frost.signing import aggregate, commit, sign
from release.interop import verify_with_stock_tool
from release.manifest import build_manifest, manifest_message

EXAMPLE = Path(__file__).resolve().parent.parent / "examples" / "myapp"


def dkg_scene():
    ui.title("Scene 2 · Three maintainers generate ONE key, no dealer (2-of-3)")
    parts = [DKGParticipant(i, 2, 3) for i in (1, 2, 3)]
    ui.step("Round 1: each maintainer publishes commitments to a random polynomial + a ZK proof")
    r1 = {p.identifier: p.round1() for p in parts}
    for i, pkg in r1.items():
        ui.info(f"maintainer {i} C₀", ui.short(pkg.commitments[0].encode()))
    ui.step("Round 2: proofs verified; shares exchanged privately and checked (Feldman VSS)")
    out = {p.identifier: p.round2(r1) for p in parts}
    results = [p.finalize({s: out[s][p.identifier] for s in out if s != p.identifier}) for p in parts]
    key_shares = [ks for ks, _ in results]
    pkg = results[0][1]
    for ks in key_shares:
        ui.info(f"maintainer {ks.identifier} holds", f"share s{ks.identifier} = {ui.short(ks.secret_share)}")
    ui.info("group public key", ui.short(pkg.group_public_key.encode(), 32))
    ui.good("Nobody, at any point, held the full private key")
    return key_shares, pkg


def sign_scene(key_shares, pkg):
    ui.title("Scene 3 · Maintainers 1 and 3 approve release myapp 1.0")
    manifest = build_manifest(EXAMPLE, "myapp", "1.0")
    msg = manifest_message(manifest)
    ui.info("files", ", ".join(manifest["files"]))
    ui.info("merkle root", manifest["merkle_root"][:32] + "…")

    signers = [k for k in key_shares if k.identifier in (1, 3)]
    ui.step("Round 1: each signer commits to two fresh nonces (D, E)")
    nonces = {k.identifier: commit(k) for k in signers}
    cm = [n.commitment for n in nonces.values()]
    ui.step("Round 2: each returns z_i = d_i + e_i·ρ_i + λ_i·s_i·c")
    shares = {k.identifier: sign(k, nonces[k.identifier], msg, cm) for k in signers}
    for i, z in shares.items():
        ui.info(f"maintainer {i} z", ui.short(z))
    sig = aggregate(cm, msg, shares, pkg)
    ui.step("Coordinator checks each share and sums them into one 64-byte Ed25519 signature")
    ui.info("signature", sig.hex()[:48] + "…")

    ok, tool, detail = verify_with_stock_tool(pkg.group_public_key.encode(), msg, sig)
    ui.step(f"Verify with a stock tool, no FROST code involved: {tool}")
    ui.console.print(f"    [dim]$ {detail}[/dim]")
    if ok:
        ui.good(f"{tool}: signature verified")
    else:
        ui.bad(f"{tool}: verification failed")


SCENES = {
    1: ("Break: nonce reuse leaks a single key", lambda ctx: nonce_reuse.run()),
    2: ("Distributed key generation", lambda ctx: ctx.update(zip(("ks", "pkg"), dkg_scene()))),
    3: ("Threshold signing + stock verification", lambda ctx: sign_scene(ctx["ks"], ctx["pkg"])),
    4: ("Stolen laptop", lambda ctx: single_share.run(ctx["ks"], ctx["pkg"])),
    5: ("Corrupt maintainer", lambda ctx: malicious_signer.run(ctx["ks"], ctx["pkg"])),
    6: ("Rogue-key attack: break & fix", lambda ctx: rogue_key.run()),
    7: ("Tampered download", lambda ctx: tampered_release.run(ctx["ks"], ctx["pkg"])),
}
NEEDS_KEYS = {3, 4, 5, 7}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--pause", choices=["scene", "step", "none"], default="scene")
    ap.add_argument("--no-pause", action="store_true", help="same as --pause none")
    ap.add_argument("--only", type=int, choices=sorted(SCENES))
    args = ap.parse_args()
    mode = "none" if args.no_pause else args.pause
    ui.PAUSE = mode == "step"

    ctx: dict = {}
    order = [args.only] if args.only else list(SCENES)
    if args.only in NEEDS_KEYS:
        ctx["ks"], ctx["pkg"] = _quiet_dkg()
    for n in order:
        if mode == "scene":
            ui.console.input(f"[bold magenta]▶ Scene {n}: {SCENES[n][0]}[/bold magenta] [dim](enter)[/dim]")
        SCENES[n][1](ctx)
        ui.console.print()
    ui.console.rule("[bold green]No single laptop, server, or mistake can sign for everyone")


def _quiet_dkg():
    from frost.dkg import run_dkg
    return run_dkg(2, 3)


if __name__ == "__main__":
    main()
