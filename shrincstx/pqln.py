"""Run py-pqln (the post-quantum Lightning prototype, external/py-pqln) against this repo's SHRINCSnet node.

pqln imports the bitcoin-dev test framework from $PQLN_BITCOIN_DEV/test/functional, and its regtest
tests start bitcoind from $PQLN_BITCOIN_DEV/build/bin. We build that layout from symlinks in
.pqln/bitcoin-dev (gitignored), so there is a single copy of each:
  test/functional/test_framework -> shrincstx/vendor/test_framework   (vendored at the node's commit)
  build/bin                      -> the node bundle's bin/            (SHRINCSNET_BIN)

  ./pqln node NAME [pqln.node options]    start a node in ln/NAME on SHRINCSnet (foreground)
  ./pqln cli NAME METHOD [PARAMS...]      call a running node's control port
  ./pqln fund NAME SATS [--fee-rate R]    pay the node's P2MR address from this repo's P2MR wallet
  ./pqln run FILE [ARGS...]               run a py-pqln script, e.g. tests/e2e_regtest.py
  ./pqln env                              print the exports, for eval "$(./pqln env)"
"""
import json
import os
import sys

from . import config

ROOT = config.ROOT
PQLN_DIR = os.path.join(ROOT, "external", "py-pqln")
FW_DIR = os.path.join(ROOT, "shrincstx", "vendor", "test_framework")
LAYOUT = os.path.join(ROOT, ".pqln", "bitcoin-dev")
LN_DIR = os.path.join(ROOT, "ln")
BASE_PORT = 39735  # node k listens for peers on BASE_PORT + 10k and for control on the port after it
SIGNET_RPCPORT = 38332


def _symlink(target, link):
    os.makedirs(os.path.dirname(link), exist_ok=True)
    if os.path.islink(link) and os.readlink(link) == target:
        return
    if os.path.lexists(link):
        os.remove(link)
    os.symlink(target, link)


def setup(cfg):
    """Check the submodule and (re)build the symlink layout; return the environment for pqln."""
    if not os.path.exists(os.path.join(PQLN_DIR, "pqln", "node.py")):
        sys.exit("external/py-pqln is empty: run `git submodule update --init`")
    _symlink(FW_DIR, os.path.join(LAYOUT, "test", "functional", "test_framework"))
    _symlink(cfg.bin_dir, os.path.join(LAYOUT, "build", "bin"))
    env = dict(os.environ)
    env["PQLN_BITCOIN_DEV"] = LAYOUT
    env["PYTHONPATH"] = PQLN_DIR + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    return env


def _conf_value(cfg, key):
    if cfg.conf and os.path.exists(cfg.conf):
        with open(cfg.conf) as f:
            for line in f:
                k, _, v = line.partition("=")
                if k.strip() == key:
                    return v.strip()
    return None


def _ports(name):
    """Ports for node NAME: remembered in ln/NAME/pqln-ports.json, else the first free slot."""
    path = os.path.join(LN_DIR, name, "pqln-ports.json")
    if os.path.exists(path):
        with open(path) as f:
            return json.load(f)
    used = set()
    if os.path.isdir(LN_DIR):
        for other in os.listdir(LN_DIR):
            p = os.path.join(LN_DIR, other, "pqln-ports.json")
            if os.path.exists(p):
                with open(p) as f:
                    used.add(json.load(f)["peer"])
    peer = next(BASE_PORT + 10 * k for k in range(100) if BASE_PORT + 10 * k not in used)
    ports = {"peer": peer, "control": peer + 1}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(ports, f)
    return ports


def _has(args, flag):
    return any(a == flag or a.startswith(flag + "=") for a in args)


def node_argv(cfg, name, extra):
    """pqln.node arguments for SHRINCSnet; anything in `extra` overrides the defaults."""
    ports = _ports(name)
    defaults = [
        ("--datadir", os.path.join(LN_DIR, name)),
        ("--network", "signet"),
        ("--bitcoin-datadir", cfg.datadir or os.path.expanduser("~/.bitcoin")),
        ("--rpcport", _conf_value(cfg, "rpcport") or str(SIGNET_RPCPORT)),
        ("--wallet", cfg.wallet),  # pqln needs a loaded bitcoind wallet for its RPC URL
        ("--peer-port", str(ports["peer"])),
        ("--control-port", str(ports["control"])),
    ]
    argv = [a for flag, value in defaults if not _has(extra, flag) for a in (flag, value)]
    # Coins stay in P2MR outputs: fund from, close to and sweep into the node's P2MR address.
    if "--classical-wallet" in extra:
        extra = [a for a in extra if a != "--classical-wallet"]
    elif "--pq-wallet" not in extra:
        argv.append("--pq-wallet")
    return argv + list(extra)


def control_port(name):
    path = os.path.join(LN_DIR, name, "pqln-ports.json")
    if not os.path.exists(path):
        sys.exit(f"no pqln node {name!r}: start it with ./pqln node {name}")
    with open(path) as f:
        return json.load(f)["control"]


def fund(cfg, name, sats, fee_rate):
    """Pay node NAME's P2MR address from this repo's P2MR wallet (change returns to the wallet)."""
    sys.path.insert(0, PQLN_DIR)
    from pqln.cli import call  # noqa: E402  (stdlib only; no test framework needed)
    from . import pqwallet, report
    from .locks.common import Ctx, LockError, Payment

    info = call(control_port(name), "pqaddress")
    addr = info["address"] if isinstance(info, dict) else info
    ctx = Ctx(cfg, as_json=False, dry_run=False, stateless=False, broadcast_via=cfg.broadcast)
    spk = ctx.node.address_spk(addr)
    try:
        res = pqwallet.pay(ctx, [Payment(spk, sats, f"{addr} (pqln node {name})")], fee_rate=fee_rate,
                           title=f"funded pqln node {name} from the P2MR wallet")
    except LockError as e:
        sys.exit(f"error: {e}")
    res.setdefault("next", []).append("pqln counts confirmed coins only: wait one block before `open`")
    report.emit(res)


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help", "help"):
        print(__doc__.split("\n\n", 1)[1])
        return 0
    cfg = config.load()
    env = setup(cfg)
    cmd, rest = argv[0], argv[1:]
    py = sys.executable
    if cmd == "env":
        print(f"export PQLN_BITCOIN_DEV={env['PQLN_BITCOIN_DEV']}")
        print(f"export PYTHONPATH={env['PYTHONPATH']}")
        return 0
    if cmd == "node" and rest:
        name, extra = rest[0], rest[1:]
        args = [py, "-m", "pqln.node", *node_argv(cfg, name, extra)]
    elif cmd == "cli" and len(rest) >= 2:
        args = [py, "-m", "pqln.cli", "--control", str(control_port(rest[0])), *rest[1:]]
    elif cmd == "fund" and len(rest) >= 2:
        fee_rate = 1.0
        if "--fee-rate" in rest:
            i = rest.index("--fee-rate")
            fee_rate = float(rest[i + 1])
            rest = rest[:i] + rest[i + 2:]
        fund(cfg, rest[0], int(rest[1]), fee_rate)
        return 0
    elif cmd == "run" and rest:
        script = rest[0] if os.path.isabs(rest[0]) else os.path.join(PQLN_DIR, rest[0])
        args = [py, script, *rest[1:]]
    else:
        print(__doc__.split("\n\n", 1)[1], file=sys.stderr)
        return 2
    os.chdir(PQLN_DIR)
    os.execvpe(args[0], args, env)


if __name__ == "__main__":
    sys.exit(main())
