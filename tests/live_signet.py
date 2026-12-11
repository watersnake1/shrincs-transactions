#!/usr/bin/env python3
"""Live end-to-end run of every shrincstx transaction type on SHRINCSnet.

    python3 tests/live_signet.py                 # preflight only: node, wallet, faucet; prints the plan
    python3 tests/live_signet.py --broadcast     # really funds, signs and broadcasts (test coins)

It drives the real CLI (`./stx --json ...`) against the local node, exactly as a user would,
so every transaction passes the node's testmempoolaccept before it is broadcast. Steps:

  1. recovery locks first (pwlock + multisig with --recovery-blocks 2), so their timelocks run
  2. pwlock: signed (password + SHRINCS key, with OP_RETURN) and bare (password only), leaf A
  3. attest: statement with change back to the vault, statement that moves the identity
     (kind 1 + CHAIN), announcement by P2MR program (kind 4); each one verified with `attest verify`
  4. multisig 2-of-3: prepare -> cosign x2 (separate keystores) -> finalize -> `multisig verify`
  5. once the recovery coins are 2 blocks deep: pwlock leaf B and multisig leaf B (co-signers only)

Coins come from the P2MR wallet (`stx wallet init` makes it; `--faucet` tops it up) and every
change output returns to it, so nothing this run holds sits in a classical output.

Everything this run creates uses a unique name prefix (default liveYYYYmmddHHMM): locks in
locks/, SHRINCS keys in the main keystore, co-signer keystores in keys/<prefix>-cosigner-*.json.
A summary with every txid and explorer link is written to locks/<prefix>.live-summary.json.

This file is not collected by `python3 -m unittest discover tests` (its name does not start with test).
"""
import argparse
import datetime
import json
import os
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
import shrincstx  # noqa: E402,F401
from shrincstx import config  # noqa: E402
from shrincstx.node import Node, NodeError  # noqa: E402

CFG = config.load()
NODE = Node(CFG)
LOG = []        # (step, txid) of every broadcast transaction, in order


class LiveError(RuntimeError):
    pass


def say(msg):
    print(f"[{datetime.datetime.now():%H:%M:%S}] {msg}", flush=True)


def stx(*args):
    """Run `./stx --json ARGS`; return its JSON output, or raise with its error text."""
    cmd = [sys.executable, "-m", "shrincstx", "--json", *map(str, args)]
    r = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    if r.returncode != 0:
        raise LiveError(f"stx {' '.join(map(str, args))}\n{r.stderr.strip()}\n{r.stdout.strip()}")
    return json.loads(r.stdout) if r.stdout.strip() else {}


def record(step, res, key="txid"):
    txid = res[key] if key != "funding" else res["funding"].split(":")[0]
    LOG.append((step, txid))
    say(f"{step}: {txid}  {CFG.tx_url(txid)}")
    return txid


def funding_outpoint(res):
    txid, rest = res["funding"].split(":", 1)
    return txid, int(rest.split()[0])


def confirmations(txid, vout):
    out = NODE.gettxout(txid, vout)
    return int(out.get("confirmations", 0)) if out else None


def wait_confirmations(txid, vout, need, timeout):
    say(f"waiting for {txid}:{vout} to reach {need} confirmation(s) (blocks every ~150 s)")
    deadline = time.time() + timeout
    while time.time() < deadline:
        c = confirmations(txid, vout)
        if c is None:
            raise LiveError(f"{txid}:{vout} is spent or unknown")
        if c >= need:
            return c
        time.sleep(15)
    raise LiveError(f"timed out waiting for {txid}:{vout} to reach {need} confirmations")


def in_node(txid):
    try:
        NODE.getrawtransaction(txid)
        return True
    except NodeError:
        return False


# ---------------------------------------------------------------------------
def preflight(args):
    """Node reachable, P2MR wallet present and funded (all coins live in P2MR; the faucet pays it directly)."""
    height = NODE.block_height()
    if not os.path.exists(os.path.join(CFG.locks_dir, f"{CFG.p2mr_wallet}.json")):
        if not args.broadcast:
            raise LiveError("no P2MR wallet yet: run `./stx wallet init` first")
        stx("wallet", "init")
    bal = stx("wallet", "balance")
    have = int(bal["balance"].split()[0])
    need = args.sats * 7 + 50_000  # seven funded locks, plus fees
    say(f"node height {height}; P2MR wallet {bal['address']}: {have} sats; this run needs about {need}")
    if have < need:
        if not args.faucet or not args.broadcast:
            raise LiveError("not enough coins in the P2MR wallet: rerun with --faucet, or `./stx faucet`")
        res = stx("faucet", "--sats", 100_000_000)
        record("faucet claim (into the P2MR wallet)", res)
        deadline = time.time() + args.timeout
        while not in_node(res["txid"]):  # spendable once our node has it (unconfirmed is fine)
            if time.time() > deadline:
                raise LiveError("faucet transaction never reached the node")
            time.sleep(5)
    return height


def step_recovery_setup(p, args):
    """Fund the leaf-B locks first so their 2-block timelocks run while the other steps go."""
    stx("pwlock", "new", f"{p}-pwrec", "--type", "sig", "--random", "--recovery-blocks", 2)
    pw_fund = funding_outpoint(stx("fund", f"{p}-pwrec", "--sats", args.sats))
    LOG.append(("fund pwlock (recovery)", pw_fund[0]))

    keys = []
    for who in ("alice", "bob", "carol"):
        ks = os.path.join(CFG.keys_dir, f"{p}-rec-cosigner-{who}.json")
        r = stx("multisig", "keygen", f"{p}-rec-{who}", "--keystore", ks)
        keys.append((f"{p}-rec-{who}", ks, r["public_file"]))
    stx("multisig", "new", f"{p}-msrec", *sum((["--cosigner", pub] for _, _, pub in keys), []),
        "--threshold", 2, "--recovery-blocks", 2)
    ms_fund = funding_outpoint(stx("fund", f"{p}-msrec", "--sats", args.sats))
    LOG.append(("fund multisig (recovery)", ms_fund[0]))
    return pw_fund, ms_fund, keys


def step_pwlock(p, args):
    stx("pwlock", "new", f"{p}-pwsig", "--type", "sig", "--random")
    record("fund pwlock sig", stx("fund", f"{p}-pwsig", "--sats", args.sats), "funding")
    record("pwlock sig spend (leaf A)", stx("pwlock", "spend", f"{p}-pwsig", "--use-stored",
                                            "--op-return-text", f"{p}: password + SHRINCS signature"))

    stx("pwlock", "new", f"{p}-pwbare", "--type", "bare", "--random")
    record("fund pwlock bare", stx("fund", f"{p}-pwbare", "--sats", args.sats), "funding")
    record("pwlock bare spend (leaf A)", stx("pwlock", "spend", f"{p}-pwbare", "--use-stored"))


def step_attest(p, args):
    v1, v2, v3 = f"{p}-id1", f"{p}-id2", f"{p}-id3"
    addr = {v: stx("attest", "new", v)["address"] for v in (v1, v2, v3)}
    record("fund attest vault", stx("fund", v1, "--sats", args.sats), "funding")

    t1 = record("attest #1 (change to same vault)", stx("attest", "attest", v1, "--text", f"{p} statement 1"))
    t2 = record("attest #2 (identity moves, kind 1 + CHAIN)",
                stx("attest", "attest", v1, "--text", f"{p} moving to id2", "--next-vault", v2))
    t3 = record("attest #3 (announce next vault by P2MR program, kind 4)",
                stx("attest", "attest", v2, "--next-vault", v3, "--next-vault-program"))

    # Anyone can check these from chain data alone; the CLI exits non-zero if any check fails.
    for txid, vault in ((t1, addr[v1]), (t2, addr[v1]), (t3, addr[v2])):
        res = stx("attest", "verify", txid, "--expect-vault", vault)
        if "VALID" not in res.get("title", "") or "INVALID" in res.get("title", ""):
            raise LiveError(f"attest verify {txid}: {res.get('title')}")
        say(f"attest verify {txid[:16]}…: {res['title'].split(': ')[-1]}")


def multisig_sign(request, signers):
    files = []
    for key_id, ks, _ in signers:
        files.append(stx("multisig", "cosign", request, "--key", key_id, "--keystore", ks, "--yes")["signature_file"])
    return files


def check_multisig_verify(txid, leaf):
    res = stx("multisig", "verify", txid)
    info = res.get("input 0")
    if not isinstance(info, dict) or info.get("leaf") != leaf or not info.get("all_signatures_valid") \
            or not info.get("count_matches_threshold") or not info.get("control_block_ok"):
        raise LiveError(f"multisig verify {txid}: {info}")
    say(f"multisig verify {txid[:16]}…: leaf {leaf}, co-signers {info['cosigners_signed']} signed, all valid")


def step_multisig(p, args):
    keys = []
    for who in ("alice", "bob", "carol"):
        ks = os.path.join(CFG.keys_dir, f"{p}-cosigner-{who}.json")
        r = stx("multisig", "keygen", f"{p}-{who}", "--keystore", ks)
        keys.append((f"{p}-{who}", ks, r["public_file"]))
    name = f"{p}-ms"
    new = stx("multisig", "new", name, *sum((["--cosigner", pub] for _, _, pub in keys), []), "--threshold", 2)
    cosign_file = new["cosign_file"].split(" (")[0]
    record("fund multisig", stx("fund", name, "--sats", args.sats), "funding")
    req = stx("multisig", "prepare", name, "--op-return-text", f"{p}: 2-of-3 SHRINCS multisig")["request"]
    # alice also checks the request against the public cosign file she was given at setup
    sigs = [stx("multisig", "cosign", req, "--key", keys[0][0], "--keystore", keys[0][1],
                "--cosign-info", cosign_file, "--yes")["signature_file"]]
    sigs += multisig_sign(req, [keys[2]])
    txid = record("multisig 2-of-3 spend (leaf A: holder + alice + carol)", stx("multisig", "finalize", name, *sigs))
    check_multisig_verify(txid, "A")


def step_recovery_spend(p, args, pw_fund, ms_fund, keys):
    wait_confirmations(*pw_fund, 2, args.timeout)
    record("pwlock recovery (leaf B, CSV 2)", stx("pwlock", "recover", f"{p}-pwrec"))

    wait_confirmations(*ms_fund, 2, args.timeout)
    req = stx("multisig", "prepare", f"{p}-msrec", "--recovery")["request"]
    sigs = multisig_sign(req, [keys[1], keys[2]])  # bob + carol, no holder
    txid = record("multisig recovery (leaf B: bob + carol, no holder)", stx("multisig", "finalize", f"{p}-msrec", *sigs))
    check_multisig_verify(txid, "B")


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--broadcast", action="store_true", help="really fund, sign and broadcast (test coins)")
    ap.add_argument("--faucet", action="store_true", help="claim 1 sBTC first if the wallet is short")
    ap.add_argument("--prefix", default=f"live{datetime.datetime.now():%Y%m%d%H%M}", help="name prefix for this run")
    ap.add_argument("--sats", type=int, default=100_000, help="amount per lock (default 100,000)")
    ap.add_argument("--skip-recovery", action="store_true", help="skip the leaf-B steps (saves ~5-10 minutes)")
    ap.add_argument("--timeout", type=int, default=1800, help="max seconds to wait for confirmations")
    args = ap.parse_args()
    p = args.prefix

    height = preflight(args)
    if not args.broadcast:
        say(f"preflight ok (height {height}). Dry plan for prefix {p}:")
        for line in __doc__.split("Steps:")[1].split("Everything")[0].strip().splitlines():
            print("   ", line.strip())
        say("nothing was sent; rerun with --broadcast to do it for real")
        return 0

    started = datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds")
    failed = None
    try:
        rec = None if args.skip_recovery else step_recovery_setup(p, args)
        step_pwlock(p, args)
        step_attest(p, args)
        step_multisig(p, args)
        if rec:
            step_recovery_spend(p, args, *rec)
    except LiveError as e:
        failed = str(e)
        say(f"FAILED: {e}")

    summary = {"prefix": p, "started": started, "start_height": height, "end_height": NODE.block_height(),
               "ok": failed is None, "error": failed,
               "transactions": [{"step": s, "txid": t, "url": CFG.tx_url(t)} for s, t in LOG]}
    os.makedirs(CFG.locks_dir, exist_ok=True)
    path = os.path.join(CFG.locks_dir, f"{p}.live-summary.json")
    with open(path, "w") as f:
        json.dump(summary, f, indent=2)
    print()
    print(f"{'step':58} txid")
    for s, t in LOG:
        print(f"{s:58} {t}")
    say(f"{'all steps passed' if failed is None else 'stopped early'}; summary: {path}")
    return 0 if failed is None else 1


if __name__ == "__main__":
    sys.exit(main())
