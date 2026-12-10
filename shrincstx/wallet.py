"""The funder wallet: an ordinary bitcoind descriptor wallet that receives faucet coins and funds locks.

bitcoind's wallet can pay to P2MR (tb1z) addresses but cannot hold SHRINCS keys or sign
P2MR spends; those live in the SHRINCS keystore instead."""
import datetime
import os
import subprocess

from .keystore import atomic_write_json  # noqa: F401  (same folder conventions)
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


def init(ctx):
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
    address = node.new_wallet_address("bech32m")
    path = dump_keys(ctx)
    return {
        "title": f"funder wallet {cfg.wallet}",
        "created": created,
        "loaded": loaded,
        "receive_address": address,
        "keys_file": f"{path} (private descriptors, mode 600, gitignored)",
        "keystore": f"{cfg.keystore} (SHRINCS keys; created by `key new` or the lock commands)",
        "links": {"address": cfg.address_url(address)},
        "next": [f"stx faucet --address {address}   (or just: stx faucet)"],
    }


def dump_keys(ctx):
    """Write the wallet's private descriptors to keys/wallet-keys.txt (gitignored, mode 600)."""
    cfg = ctx.cfg
    descs = ctx.node.wallet_call("listdescriptors", "true")
    os.makedirs(cfg.keys_dir, mode=0o700, exist_ok=True)
    path = keys_file(cfg)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(f"# SHRINCSnet funder wallet '{cfg.wallet}' - PRIVATE KEYS, never commit or share\n")
        f.write(f"# dumped {datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')} "
                f"with `bitcoin-cli -signet -rpcwallet={cfg.wallet} listdescriptors true`\n")
        f.write(f"# restore: createwallet + importdescriptors with these descriptors\n\n")
        for d in descs["descriptors"]:
            f.write(f"{d['desc']}\n")
        f.write("\n# SHRINCS keys are not here: see the keystore file (SHRINCSNET_KEYSTORE).\n")
    return path


def balance(ctx):
    b = ctx.node.wallet_call("getbalances")["mine"]
    return {"title": f"funder wallet {ctx.cfg.wallet}", "trusted": f"{b['trusted']:.8f}",
            "untrusted_pending": f"{b['untrusted_pending']:.8f}", "immature": f"{b['immature']:.8f}"}


def address(ctx):
    a = ctx.node.new_wallet_address("bech32m")
    return {"title": "funder wallet address", "address": a, "links": {"address": ctx.cfg.address_url(a)}}
