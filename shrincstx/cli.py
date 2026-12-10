"""Command line: `python3 -m shrincstx ...` or `./stx ...`."""
import argparse
import importlib
import os
import sys

from . import config, faucet, report, wallet
from .esplora import EsploraError
from .faucet import FaucetError
from .keystore import KeystoreError
from .locks.common import Ctx, Lock, LockError, fund, status
from .node import NodeError

# Each lock type module exposes register(subparsers); missing modules are skipped.
LOCK_TYPES = ["pwlock", "attest", "multisig"]


def _cmd_faucet(ctx, a):
    if a.info:
        i = faucet.info(ctx.cfg)
        return {"title": "faucet", **{k: v for k, v in i.items() if not isinstance(v, (list, dict))}}
    addr = a.address or ctx.node.new_wallet_address("bech32m")
    res = faucet.claim(ctx.cfg, addr, a.sats)
    return {
        "title": "faucet claim",
        "address": addr,
        "sats": a.sats or "default (10,000,000)",
        "proof_of_work": f"{res['bits']} bits, nonce {res['nonce']}",
        "txid": res["txid"],
        "links": {"tx": ctx.cfg.tx_url(res["txid"]), "address": ctx.cfg.address_url(addr)},
        "next": [report.confirmation_hint(), "one claim per 15 min per IP and address"],
    }


def _cmd_key(ctx, a):
    ks = ctx.keystore_at(a.keystore)
    if a.key_cmd == "new":
        pk = ks.new_key(a.id)
        return {"title": f"new SHRINCS key {a.id}", "keystore": ks.path, "pubkey": pk.hex(),
                "stateful_signatures": "65 (counters 0-64), then stateless"}
    if a.key_cmd == "show":
        e = ks.entry(a.id)
        return {"title": f"key {a.id}", "keystore": ks.path, "pubkey": ks.pubkey(a.id).hex(),
                "structure": e["structure"], "next_counter": ks.next_counter(a.id) if ks.next_counter(a.id)
                is not None else "exhausted (stateless only)", "signatures_made": len(e["used"])}
    rows = {k: f"next counter {ks.next_counter(k)}" for k in ks.ids()}
    return {"title": f"keys in {ks.path}", "keys": rows or "none"}


def _cmd_locks(ctx, a):
    rows = {}
    if os.path.isdir(ctx.cfg.locks_dir):
        for fn in sorted(os.listdir(ctx.cfg.locks_dir)):
            if fn.endswith(".json") and not fn.endswith((".request.json", ".attest.json", ".sig.json")):
                try:
                    lk = Lock.load(ctx.cfg, os.path.join(ctx.cfg.locks_dir, fn))
                    rows[lk.name] = f"{lk.type:9} {lk.address}"
                except (LockError, KeyError, ValueError):
                    pass
    return {"title": f"locks in {ctx.cfg.locks_dir}", "locks": rows or "none"}


def build_parser():
    p = argparse.ArgumentParser(prog="stx", description="PQSB-style transactions on SHRINCSnet with native SHRINCS signatures.")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--dry-run", action="store_true",
                   help="sign and check with testmempoolaccept, but do not broadcast (still uses SHRINCS counters)")
    p.add_argument("--stateless", action="store_true", help="sign statelessly (5,777 B) instead of using a counter")
    p.add_argument("--broadcast-via", choices=["node", "esplora"], help="default: SHRINCSNET_BROADCAST or node")
    sub = p.add_subparsers(dest="command", required=True)

    w = sub.add_parser("wallet", help="the bitcoind funder wallet")
    wsub = w.add_subparsers(dest="wallet_cmd", required=True)
    wsub.add_parser("init", help="create/load the funder wallet and dump its keys to keys/wallet-keys.txt")
    wsub.add_parser("address", help="a new receive address")
    wsub.add_parser("balance")
    wsub.add_parser("dump-keys", help="rewrite keys/wallet-keys.txt")
    w.set_defaults(func=lambda ctx, a: {"init": wallet.init, "address": wallet.address, "balance": wallet.balance,
                                        "dump-keys": lambda c: {"title": "keys dumped", "file": wallet.dump_keys(c)}}[a.wallet_cmd](ctx))

    f = sub.add_parser("faucet", help="claim test coins (solves the faucet's proof of work)")
    f.add_argument("--address", help="default: a new funder wallet address")
    f.add_argument("--sats", type=int, help="10,000..100,000,000 (default 10,000,000)")
    f.add_argument("--info", action="store_true", help="show faucet limits and balance")
    f.set_defaults(func=_cmd_faucet)

    k = sub.add_parser("key", help="SHRINCS keys in the keystore")
    k.add_argument("--keystore", help="keystore file (default: SHRINCSNET_KEYSTORE)")
    ksub = k.add_subparsers(dest="key_cmd", required=True)
    kn = ksub.add_parser("new")
    kn.add_argument("id")
    ksh = ksub.add_parser("show")
    ksh.add_argument("id")
    ksub.add_parser("list")
    k.set_defaults(func=_cmd_key)

    fu = sub.add_parser("fund", help="pay to a lock's address from the funder wallet")
    fu.add_argument("lock")
    fu.add_argument("--sats", type=int, required=True)
    fu.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    fu.set_defaults(func=lambda ctx, a: fund(ctx, Lock.load(ctx.cfg, a.lock), a.sats, a.fee_rate))

    st = sub.add_parser("status", help="a lock's scripts, coins and spends")
    st.add_argument("lock")
    st.set_defaults(func=lambda ctx, a: status(ctx, Lock.load(ctx.cfg, a.lock)))

    ls = sub.add_parser("locks", help="list lock files")
    ls.set_defaults(func=_cmd_locks)

    for name in LOCK_TYPES:
        # A broken lock module disables only its own command, never the whole CLI.
        try:
            mod = importlib.import_module(f".locks.{name}", __package__)
            mod.register(sub)
        except Exception as e:  # noqa: BLE001
            print(f"warning: lock type '{name}' unavailable: {type(e).__name__}: {e}", file=sys.stderr)
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    cfg = config.load()
    ctx = Ctx(cfg, as_json=args.json, dry_run=args.dry_run, stateless=args.stateless,
              broadcast_via=args.broadcast_via or cfg.broadcast)
    try:
        result = args.func(ctx, args)
    except (LockError, NodeError, EsploraError, FaucetError, KeystoreError, ValueError) as e:
        if getattr(e, "result", None):  # e.g. a verify report listing which checks failed
            report.emit(e.result, ctx.as_json)
        print(f"error: {e}", file=sys.stderr)
        return 1
    if result is not None:
        report.emit(result, ctx.as_json)
    return 0
