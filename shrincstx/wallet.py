"""Wallet setup: bitcoind's descriptor wallet (made with bitcoin-wallet) plus the P2MR wallet.

bitcoind's wallet can pay to P2MR (tb1z) addresses but cannot hold SHRINCS keys or sign P2MR
spends, and its own outputs are classical (tb1p/tb1q). So coins live in the P2MR wallet
(pqwallet.py); bitcoind's wallet is only a bridge whose coins are swept into P2MR."""
import datetime
import os
import subprocess

from .node import NodeError


def _signet_args(cfg):
    """The [signet] options from bitcoin.conf. bitcoin-wallet needs -signetchallenge: the wallet file
    records the network magic, which is derived from the challenge, and bitcoind refuses a mismatch."""
    args = []
    if cfg.conf and os.path.exists(cfg.conf):
        with open(cfg.conf) as f:
            for line in f:
                key = line.split("=", 1)[0].strip()
                if key in ("signetchallenge", "signetblocktime"):
                    args.append(f"-{line.strip()}")
    return args


def _wallet_tool(cfg, *args):
    cmd = [os.path.join(cfg.bin_dir, "bitcoin-wallet"), "-signet", *_signet_args(cfg)]
    if cfg.datadir:
        cmd.append(f"-datadir={cfg.datadir}")
    cmd += list(args)
    r = subprocess.run(cmd, capture_output=True, text=True)
    if r.returncode != 0:
        raise NodeError(f"bitcoin-wallet {' '.join(args)}: {r.stderr.strip() or r.stdout.strip()}")
    return r.stdout.strip()


def keys_file(cfg):
    return os.path.join(cfg.keys_dir, "wallet-keys.txt")


def init(ctx, hybrid=False, recovery_blocks=None, fee_rate=1.0):
    """Create/load bitcoind's wallet, create the P2MR wallet, and sweep any classical coins into it."""
    from . import pqwallet
    from .locks import common
    if ctx.cfg.app:  # the installed app has no bitcoind wallet: coins go straight to P2MR
        lock, made = pqwallet.init(ctx, hybrid=hybrid, recovery_blocks=recovery_blocks or common.DEFAULT_RECOVERY_BLOCKS)
        return {"title": "P2MR wallet ready", "p2mr_wallet": f"{lock.address} ({'new' if made else 'existing'})",
                "links": {"p2mr_wallet": ctx.cfg.address_url(lock.address)}}
    node_res = node_init(ctx)
    lock, made = pqwallet.init(ctx, hybrid=hybrid, recovery_blocks=recovery_blocks or common.DEFAULT_RECOVERY_BLOCKS)
    sweep = pqwallet.sweep_node_wallet(ctx, fee_rate)
    return {
        "title": "wallets ready: coins are kept in the P2MR wallet",
        "p2mr_wallet": f"{lock.address} ({'new' if made else 'existing'}: {lock.path})",
        "p2mr_leaves": {n: f"{v['role']}: {v['asm']}" for n, v in lock.data["leaves"].items()},
        "bitcoind_wallet": f"{ctx.cfg.wallet} ({'created' if node_res['created'] else 'existing'}; "
                           "a bridge only: its coins are swept into P2MR)",
        "keys_file": node_res["keys_file"],
        "keystore": f"{ctx.cfg.keystore} (SHRINCS keys of the P2MR wallet and all locks)",
        "sweep": f"{sweep['amount']} moved in {sweep['txid']}" if sweep.get("txid") else sweep["title"],
        "links": {"p2mr_wallet": ctx.cfg.address_url(lock.address)},
        "next": ["stx faucet   (pays the P2MR wallet directly)", "stx wallet balance"],
    }


def node_init(ctx):
    """Create (with bitcoin-wallet) and load bitcoind's descriptor wallet; dump its keys to keys/wallet-keys.txt."""
    cfg, node = ctx.cfg, ctx.node
    created = loaded = False
    existing = [w["name"] for w in node.call("listwalletdir")["wallets"]]
    if cfg.wallet not in existing:
        # Offline creation with the bitcoin-wallet tool (a descriptor wallet), then load it in bitcoind.
        _wallet_tool(cfg, f"-wallet={cfg.wallet}", "create")
        created = True
    if cfg.wallet not in node.call("listwallets"):
        node.call("loadwallet", f"filename={cfg.wallet}", "load_on_startup=true", named=True)
        loaded = True
    path = dump_keys(ctx)
    return {"created": created, "loaded": loaded, "keys_file": f"{path} (private descriptors, mode 600, gitignored)"}


def dump_keys(ctx):
    """Write bitcoind wallet's private descriptors to keys/wallet-keys.txt (gitignored, mode 600)."""
    cfg = ctx.cfg
    descs = ctx.node.wallet_call("listdescriptors", "true")
    os.makedirs(cfg.keys_dir, mode=0o700, exist_ok=True)
    path = keys_file(cfg)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"# SHRINCSnet bitcoind wallet '{cfg.wallet}' - PRIVATE KEYS, never commit or share\n")
        f.write(f"# dumped {datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')} "
                f"with `bitcoin-cli -signet -rpcwallet={cfg.wallet} listdescriptors true`\n")
        f.write("# restore: createwallet + importdescriptors with these descriptors\n")
        f.write("# This wallet only bridges classical coins into the P2MR wallet (stx wallet sweep).\n\n")
        for d in descs["descriptors"]:
            f.write(f"{d['desc']}\n")
        f.write("\n# SHRINCS keys (P2MR wallet, locks) are not here: see the keystore file (SHRINCSNET_KEYSTORE).\n")
    return path


def address(ctx):
    from .locks import common
    lock = common.wallet_lock(ctx)
    return {"title": "P2MR wallet address", "address": lock.address,
            "links": {"address": ctx.cfg.address_url(lock.address)}}
