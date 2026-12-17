"""Command line: `python3 -m shrincstx ...` or `./stx ...`."""
import argparse
import importlib
import os
import sys

from . import config, faucet, post, pqwallet, psbt, report, wallet
from .esplora import EsploraError
from .faucet import FaucetError
from .keystore import Keystore, KeystoreError
from .locks import common
from .locks.common import Ctx, Lock, LockError, status
from .node import NodeError

# Each lock type module exposes register(subparsers); missing modules are skipped.
LOCK_TYPES = ["pwlock", "attest", "multisig"]


def _cmd_faucet(ctx, a):
    if a.info:
        i = faucet.info(ctx.cfg)
        return {"title": "faucet", **{k: v for k, v in i.items() if not isinstance(v, (list, dict))}}
    # Faucet coins go straight into a P2MR output: the P2MR wallet by default, or any tb1z lock.
    w = common.wallet_lock(ctx)
    addr = a.address or w.address
    common.require_p2mr(ctx.node.address_spk(addr), "the faucet --address")
    res = faucet.claim(ctx.cfg, addr, a.sats)
    lk = w if addr == w.address else next((lk for lk in _all_locks(ctx) if lk.address == addr), None)
    if lk is not None:
        pqwallet.record_incoming(ctx, res["txid"], "faucet", lk)  # so the coin is spendable at once
    return {
        "title": "faucet claim (into a P2MR output)",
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


_PASSWORD = None


def password_hook():
    """The keystore password: from the file descriptor in SHRINCSNET_PASSWORD_FD (read once), else typed."""
    global _PASSWORD
    if _PASSWORD is not None:
        return _PASSWORD
    fd = os.environ.get("SHRINCSNET_PASSWORD_FD")
    if fd:
        with os.fdopen(int(fd), closefd=False) as f:
            _PASSWORD = f.readline().rstrip("\n")
        return _PASSWORD
    if not sys.stdin.isatty():
        return None
    import getpass
    return getpass.getpass("keystore password: ")


def _new_password():
    import getpass
    fd = os.environ.get("SHRINCSNET_PASSWORD_FD")
    if fd:
        return password_hook()
    while True:
        pw = getpass.getpass("new keystore password (10+ characters): ")
        if len(pw) < 10:
            print("too short", file=sys.stderr)
            continue
        if getpass.getpass("again: ") == pw:
            return pw
        print("the two entries differ", file=sys.stderr)


def _cmd_keystore(ctx, a):
    from . import restore, seed
    ks, c = ctx.keystore, a.keystore_cmd
    if c == "status":
        if not ks.exists():
            return {"title": "no keystore yet", "path": ks.path,
                    "next": ["shrincs-wallet (setup wizard) or: keystore create"]}
        return {"title": "keystore", "path": ks.path,
                "encrypted": "yes (scrypt + AES-256-GCM)" if ks.encrypted else "NO: keystore encrypt",
                "recovery_phrase": "yes" if ks.has_master() else "no (keys are random: back up the file)",
                "keys": len(ks.ids())}
    if c == "encrypt":
        n = ks.encrypt(_new_password())
        return {"title": "keystore encrypted", "path": ks.path, "keys": n,
                "note": "every counter was kept; the old plaintext file was replaced"}
    if c == "change-password":
        import getpass
        ks.change_password(password_hook() or getpass.getpass("current password: "), _new_password())
        return {"title": "password changed", "path": ks.path}
    if c == "words":
        m = ks.mnemonic()
        if not m:
            return {"title": "this keystore has no recovery phrase"}
        return {"title": "recovery phrase: write it down, never type it into a website",
                "words": m[0], "passphrase": "(set)" if m[1] else "(none)"}
    if c == "create":
        if ks.exists() and ks.ids():
            raise KeystoreError(f"{ks.path} already holds keys")
        if a.restore:
            words = seed.check(input("recovery phrase (24 words): "))
        else:
            words = seed.new_mnemonic()
            print("recovery phrase, write it down now:\n\n  " + words + "\n", file=sys.stderr)
        new = Keystore.create(ks.path, _new_password(), mnemonic=words, passphrase=a.passphrase or "")
        ctx.keystore = new
        rb = a.recovery_blocks or common.DEFAULT_RECOVERY_BLOCKS
        if a.restore:
            return restore.restore(ctx, recovery_blocks=sorted({rb, common.DEFAULT_RECOVERY_BLOCKS}),
                                   new_kind="hybrid" if a.hybrid else "shrincs", new_recovery_blocks=rb,
                                   progress=lambda t: print(t, file=sys.stderr))
        lock, _ = pqwallet.init(ctx, hybrid=a.hybrid, recovery_blocks=rb)
        return {"title": "encrypted keystore and P2MR wallet created", "keystore": new.path,
                "wallet": lock.address, "links": {"wallet": ctx.cfg.address_url(lock.address)}}
    raise ValueError(c)


def _all_locks(ctx):
    return common.all_locks(ctx.cfg)


def _cmd_locks(ctx, a):
    rows = {lk.name: f"{lk.type:11} {lk.address}" for lk in _all_locks(ctx)}
    return {"title": f"locks in {ctx.cfg.locks_dir}", "locks": rows or "none"}


def _cmd_wallet(ctx, a):
    c = a.wallet_cmd
    if c == "init":
        return wallet.init(ctx, hybrid=a.hybrid, recovery_blocks=a.recovery_blocks, fee_rate=a.fee_rate)
    if c == "address":
        return wallet.address(ctx)
    if c == "balance":
        return pqwallet.balance(ctx)
    if c == "sweep":
        return pqwallet.sweep_node_wallet(ctx, a.fee_rate)
    if c == "send":
        return pqwallet.send(ctx, a.to, a.op_return_text, a.fee_rate)
    if c == "recover":
        return pqwallet.recover(ctx, a.to, a.fee_rate, a.outpoint)
    if c == "rotate":
        return pqwallet.rotate(ctx, hybrid=a.hybrid, new_backup=a.new_backup, recovery_blocks=a.recovery_blocks,
                               fee_rate=a.fee_rate)
    if c == "sweep-retired":
        return pqwallet.sweep_retired(ctx, a.fee_rate)
    if c == "new":
        return pqwallet.create_wallet(ctx, a.name, hybrid=a.hybrid, recovery_blocks=a.recovery_blocks)
    if c == "new-address":
        return pqwallet.new_address(ctx, label=a.label or "")
    if c == "list":
        rows = {}
        for lk in pqwallet.wallets(ctx):
            n = len(pqwallet.addresses(ctx, lk))
            rows[lk.name + (" (default)" if lk.name == ctx.cfg.p2mr_wallet else "")] = (
                f"{lk.address}  key {lk.key_id('main')}, "
                f"{pqwallet.counters_left(ctx.keystore, lk.key_id('main'))} stateful signature(s) left, "
                f"{n} address(es)")
        return {"title": "P2MR wallets", "wallets": rows or "none: stx wallet init"}
    return {"title": "keys dumped", "file": wallet.dump_keys(ctx)}


def build_parser():
    p = argparse.ArgumentParser(prog="stx", description="PQSB-style transactions on SHRINCSnet with native SHRINCS signatures.")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--dry-run", action="store_true",
                   help="sign and check with testmempoolaccept, but do not broadcast (still uses SHRINCS counters)")
    p.add_argument("--stateless", action="store_true", help="sign statelessly (5,777 B) instead of using a counter")
    p.add_argument("--broadcast-via", choices=["node", "esplora"], help="default: SHRINCSNET_BROADCAST or node")
    p.add_argument("-W", "--p2mr-wallet", metavar="NAME",
                   help="the P2MR wallet to use (default: SHRINCSNET_P2MR_WALLET or 'wallet'); see wallet list")
    sub = p.add_subparsers(dest="command", required=True)

    w = sub.add_parser("wallet", help="the P2MR wallet that keeps your coins (and the bitcoind bridge wallet)")
    wsub = w.add_subparsers(dest="wallet_cmd", required=True)
    wi = wsub.add_parser("init", help="create the P2MR wallet and bitcoind's wallet; sweep classical coins into P2MR")
    wi.add_argument("--hybrid", action="store_true", help="hybrid wallet keys (type 0x07: secp256k1 + P-521 + SHRINCS)")
    wi.add_argument("--recovery-blocks", type=int, help=f"leaf B delay (default {common.DEFAULT_RECOVERY_BLOCKS})")
    wi.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB for the sweep (default 1)")
    wsub.add_parser("address", help="the P2MR wallet's address (tb1z…)")
    wsub.add_parser("balance", help="P2MR wallet coins, and any classical coins left in bitcoind's wallet")
    ws = wsub.add_parser("sweep", help="move all of bitcoind wallet's (classical) coins into the P2MR wallet")
    ws.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    wse = wsub.add_parser("send", help="pay from the P2MR wallet (change returns to it)")
    wse.add_argument("--to", action="append", required=True, metavar="ADDR:SATS")
    wse.add_argument("--op-return-text")
    wse.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    wr = wsub.add_parser("recover", help="leaf B: the backup key moves a matured coin to another P2MR address")
    wr.add_argument("--to", action="append", required=True, metavar="TB1Z_ADDR[:SATS]")
    wr.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    wr.add_argument("--outpoint", metavar="TXID:N")
    wro = wsub.add_parser("rotate", help="move every coin to a wallet with a fresh key (before its counters run out)")
    kind = wro.add_mutually_exclusive_group()
    kind.add_argument("--hybrid", dest="hybrid", action="store_true", default=None,
                      help="the new main key is hybrid (type 0x07)")
    kind.add_argument("--shrincs", dest="hybrid", action="store_false", help="the new main key is plain SHRINCS")
    wro.add_argument("--new-backup", action="store_true", help="also make a new backup (leaf B) key; default: keep it")
    wro.add_argument("--recovery-blocks", type=int, help="leaf B delay for the new wallet (default: as now)")
    wro.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    wsr = wsub.add_parser("sweep-retired", help="move coins that reached a retired wallet address into the wallet")
    wsr.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    wn = wsub.add_parser("new", help="make another, named P2MR wallet with its own keys (use it with -W NAME)")
    wn.add_argument("name")
    wn.add_argument("--hybrid", action="store_true", help="hybrid keys (type 0x07: secp256k1 + P-521 + SHRINCS)")
    wn.add_argument("--recovery-blocks", type=int, default=common.DEFAULT_RECOVERY_BLOCKS,
                    help=f"leaf B delay (default {common.DEFAULT_RECOVERY_BLOCKS})")
    wna = wsub.add_parser("new-address", help="another receive address of the wallet (same keys, no new backup)")
    wna.add_argument("--label")
    wsub.add_parser("list", help="every P2MR wallet, its key and how many addresses it has")
    wsub.add_parser("dump-keys", help="rewrite keys/wallet-keys.txt (bitcoind wallet descriptors)")
    w.set_defaults(func=_cmd_wallet)

    f = sub.add_parser("faucet", help="claim test coins into a P2MR output (solves the faucet's proof of work)")
    f.add_argument("--address", help="a tb1z address (default: the P2MR wallet)")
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

    kst = sub.add_parser("keystore", help="the encrypted keystore: status, encrypt, password, recovery phrase")
    kstsub = kst.add_subparsers(dest="keystore_cmd", required=True)
    kstsub.add_parser("status", help="encrypted? recovery phrase? how many keys")
    kstsub.add_parser("encrypt", help="encrypt a plaintext keystore (counters are kept)")
    kstsub.add_parser("change-password")
    kstsub.add_parser("words", help="show the recovery phrase")
    kc = kstsub.add_parser("create", help="a new encrypted keystore with a recovery phrase, and the P2MR wallet")
    kc.add_argument("--restore", action="store_true", help="restore from an existing 24-word phrase")
    kc.add_argument("--passphrase", help="optional BIP39 passphrase (a 25th word)")
    kc.add_argument("--hybrid", action="store_true", help="hybrid wallet keys (type 0x07)")
    kc.add_argument("--recovery-blocks", type=int, help=f"leaf B delay (default {common.DEFAULT_RECOVERY_BLOCKS})")
    kst.set_defaults(func=_cmd_keystore)

    fu = sub.add_parser("fund", help="pay to a lock's address from the P2MR wallet (change stays in P2MR)")
    fu.add_argument("lock")
    fu.add_argument("--sats", type=int, required=True)
    fu.add_argument("--fee-rate", type=float, default=1.0, help="sat/vB (default 1)")
    fu.set_defaults(func=lambda ctx, a: pqwallet.fund(ctx, Lock.load(ctx.cfg, a.lock), a.sats, a.fee_rate))

    st = sub.add_parser("status", help="a lock's scripts, coins and spends")
    st.add_argument("lock")
    st.set_defaults(func=lambda ctx, a: status(ctx, Lock.load(ctx.cfg, a.lock)))

    ls = sub.add_parser("locks", help="list lock files")
    ls.set_defaults(func=_cmd_locks)

    post.register(sub)
    psbt.register(sub)

    da = sub.add_parser("dash", help="terminal dashboard: wallets, outputs, balances, Lightning, PSBTs, with actions "
                        "(new wallet/address, send, PSBTs, open/close channels)")
    da.add_argument("--once", action="store_true", help="print one snapshot and exit (with --json: as JSON)")
    da.add_argument("--interval", type=int, default=60, help="seconds between automatic refreshes (default 60)")
    da.set_defaults(func=lambda ctx, a: __import__("shrincstx.dashboard", fromlist=["run"]).run(
        ctx, once=a.once, interval=a.interval))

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
    Keystore.password_hook = password_hook
    if args.p2mr_wallet:
        cfg.p2mr_wallet = args.p2mr_wallet
    ctx = Ctx(cfg, as_json=args.json, dry_run=args.dry_run, stateless=args.stateless,
              broadcast_via=args.broadcast_via or cfg.broadcast)
    try:
        result = args.func(ctx, args)
    except (LockError, NodeError, EsploraError, FaucetError, KeystoreError, ValueError, EOFError) as e:
        if getattr(e, "result", None):  # e.g. a verify report listing which checks failed
            report.emit(e.result, ctx.as_json)
        print(f"error: {e}", file=sys.stderr)
        return 1
    if result is not None:
        report.emit(result, ctx.as_json)
    return 0
