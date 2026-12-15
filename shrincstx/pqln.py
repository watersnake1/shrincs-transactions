"""Run py-pqln (the post-quantum Lightning prototype, external/py-pqln) against this repo's SHRINCSnet node.

pqln imports the bitcoin-dev test framework from $PQLN_BITCOIN_DEV/test/functional, and its regtest
tests start bitcoind from $PQLN_BITCOIN_DEV/build/bin. We build that layout from symlinks in
.pqln/bitcoin-dev (gitignored), so there is a single copy of each:
  test/functional/test_framework -> shrincstx/vendor/test_framework   (vendored at the node's commit)
  build/bin                      -> the node bundle's bin/            (SHRINCSNET_BIN)

  ./pqln start NAME [pqln.node options]   start a node in ln/NAME in the background (options are saved
                                          on first start and reused, e.g. --proposal hashcover)
  ./pqln stop NAME                        stop it
  ./pqln status                           every node: running?, proposal, P2MR address, balance, channels
  ./pqln node NAME [pqln.node options]    run a node in the foreground instead
  ./pqln cli NAME METHOD [PARAMS...]      call a running node's control port
  ./pqln fund NAME SATS [--fee-rate R] [--dry-run]
                                          pay the node's P2MR address from this repo's P2MR wallet
  ./pqln open NAME PEER_ID SATS [--fee-rate R] [--close-to wallet|node|TB1Z_ADDR] [--dry-run]
                                          open a channel funded in ONE transaction from this repo's
                                          P2MR wallet; closes pay back to it (--close-to wallet, default)
  ./pqln run FILE [ARGS...]               run a py-pqln script, e.g. tests/e2e_regtest.py
  ./pqln env                              print the exports, for eval "$(./pqln env)"
"""
import json
import os
import signal
import subprocess
import sys
import time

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


def _node_file(name, fn):
    return os.path.join(LN_DIR, name, fn)


def _saved_options(name, extra):
    """The pqln.node options a node was first started with; a node must keep its proposal."""
    path = _node_file(name, "pqln-options.json")
    if os.path.exists(path):
        with open(path) as f:
            saved = json.load(f)
        if extra and extra != saved:
            sys.exit(f"{name} was started with {' '.join(saved) or 'the defaults'}; "
                     f"start it without options, or use a new name")
        return saved
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(list(extra), f)
    return list(extra)


def _pid(name):
    """PID of node NAME if it is running (checked against /proc, so a stale pid file is ignored)."""
    try:
        with open(_node_file(name, "pqln.pid")) as f:
            pid = int(f.read())
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read().split(b"\0")
    except (OSError, ValueError):
        return None
    return pid if b"pqln.node" in cmd and os.path.join(LN_DIR, name).encode() in cmd else None


def _call(name, method, *params, timeout=10):
    sys.path.insert(0, PQLN_DIR)
    from pqln.cli import call  # stdlib only
    return call(control_port(name), method, *params, timeout=timeout)


def start(cfg, env, name, extra):
    if _pid(name):
        sys.exit(f"{name} is already running (pid {_pid(name)})")
    extra = _saved_options(name, extra)
    args = [sys.executable, "-m", "pqln.node", *node_argv(cfg, name, extra)]
    log = open(_node_file(name, "stdout.log"), "ab")
    proc = subprocess.Popen(args, cwd=PQLN_DIR, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                            start_new_session=True)  # keeps running after this shell exits
    with open(_node_file(name, "pqln.pid"), "w") as f:
        f.write(str(proc.pid))
    for _ in range(120):
        if proc.poll() is not None:
            sys.exit(f"{name} exited at start (code {proc.returncode}); see {_node_file(name, 'node.log')}")
        try:
            info = _call(name, "getinfo")
            break
        except OSError:
            time.sleep(0.5)
    else:
        sys.exit(f"{name} did not answer on its control port; see {_node_file(name, 'node.log')}")
    print(f"{name} running (pid {proc.pid}): node_id {info['node_id']}, proposal {info['proposal']}, "
          f"peers on {info['peer_port']}, control on {control_port(name)}; log {_node_file(name, 'node.log')}")


def stop(name):
    pid = _pid(name)
    if not pid:
        sys.exit(f"{name} is not running")
    os.kill(pid, signal.SIGTERM)
    for _ in range(40):
        if not _pid(name):
            break
        time.sleep(0.25)
    print(f"{name} stopped" if not _pid(name) else f"{name} (pid {pid}) did not stop yet")


def status():
    names = sorted(n for n in os.listdir(LN_DIR) if os.path.exists(_node_file(n, "pqln-ports.json"))) \
        if os.path.isdir(LN_DIR) else []
    if not names:
        print("no pqln nodes yet: ./pqln start NAME --proposal hashcover")
    for n in names:
        if not _pid(n):
            print(f"{n}: stopped (options: {' '.join(_saved_options(n, [])) or 'defaults'})")
            continue
        try:
            info, pq = _call(n, "getinfo"), _call(n, "pqaddress", timeout=120)
            chans = _call(n, "listchannels")
        except (OSError, RuntimeError) as e:
            print(f"{n}: running (pid {_pid(n)}) but not answering: {e}")
            continue
        print(f"{n}: running (pid {_pid(n)}), proposal {info['proposal']}, node_id {info['node_id']}")
        print(f"  peers on 127.0.0.1:{info['peer_port']}, control on {control_port(n)}; connected to {len(info['peers'])} peer(s)")
        print(f"  P2MR wallet {pq['address']}: {pq['balance_sat']} sat confirmed, SHRINCS counter {pq['shrincs_counter']}")
        for c in chans:
            print(f"  channel {c.get('channel_id', '?')[:16]}… {c.get('state')} "
                  f"{json.dumps({k: v for k, v in c.items() if k not in ('channel_id', 'state')})[:160]}")


def control_port(name):
    path = os.path.join(LN_DIR, name, "pqln-ports.json")
    if not os.path.exists(path):
        sys.exit(f"no pqln node {name!r}: start it with ./pqln node {name}")
    with open(path) as f:
        return json.load(f)["control"]


def fund(cfg, name, sats, fee_rate, dry_run=False):
    """Pay node NAME's P2MR address from this repo's P2MR wallet (change returns to the wallet)."""
    from . import pqwallet, report
    from .locks.common import Ctx, LockError, Payment

    addr = _call(name, "pqaddress", timeout=120)["address"]
    ctx = Ctx(cfg, as_json=False, dry_run=dry_run, stateless=False, broadcast_via=cfg.broadcast)
    spk = ctx.node.address_spk(addr)
    try:
        res = pqwallet.pay(ctx, [Payment(spk, sats, f"{addr} (pqln node {name})")], fee_rate=fee_rate,
                           title=f"funded pqln node {name} from the P2MR wallet")
    except LockError as e:
        sys.exit(f"error: {e}")
    res.setdefault("next", []).append("pqln counts confirmed coins only: wait one block before `open`")
    report.emit(res)


def _opt(rest, flag, default=None):
    """Pop `flag VALUE` (or a bare `flag` if default is a bool) from rest."""
    if flag not in rest:
        return rest, default
    i = rest.index(flag)
    if isinstance(default, bool):
        return rest[:i] + rest[i + 1:], True
    return rest[:i] + rest[i + 2:], rest[i + 1]


def open_from_wallet(cfg, name, peer_id, sats, fee_rate=1.0, close_to="wallet", dry_run=False):
    """A channel whose funding transaction spends this repo's P2MR wallet directly (pqln openext/fundext).

    1. plan the funding payment against a stand-in P2MR output: checks the coins and fee, signs nothing;
    2. openext: the nodes negotiate and alice's node returns the channel's funding address;
    3. plan the real payment to it and hand the unsigned transaction to the node (fundext): the nodes
       exchange commitment signatures for its txid, so the channel can always be closed;
    4. only then sign it with the wallet's SHRINCS key, check it with testmempoolaccept and broadcast it."""
    from . import pqwallet, report
    from .locks import common
    from .locks.common import Ctx, LockError, Payment

    ctx = Ctx(cfg, as_json=False, dry_run=dry_run, stateless=False, broadcast_via=cfg.broadcast)
    try:
        wallet = common.wallet_lock(ctx)
        if close_to == "wallet":
            close_spk, close_label = wallet.spk, f"{wallet.address} (this repo's P2MR wallet)"
        elif close_to == "node":
            close_spk, close_label = None, f"node {name}'s own P2MR wallet"
        else:
            close_spk = ctx.node.address_spk(close_to)
            common.require_p2mr(close_spk, "--close-to")
            close_label = close_to
        stand_in = bytes([0x52, 0x20]) + bytes(32)  # same size as the channel's P2MR funding output
        preview = pqwallet.plan_pay(ctx, [Payment(stand_in, sats, "channel funding")], fee_rate=fee_rate)
        coins = ", ".join(f"{u.outpoint} ({u.sats} sats)" for u in preview["coins"])
        if dry_run:
            report.emit({"title": f"channel funding preview (dry run): nothing negotiated or signed",
                         "node": name, "peer": peer_id, "capacity": f"{sats} sats",
                         "spends": coins, "fee": f"{preview['fee']} sats at {fee_rate:g} sat/vB",
                         "change": f"{wallet.address} (P2MR wallet)", "close_to": close_label,
                         "next": [f"./pqln open {name} {peer_id} {sats}" + (f" --close-to {close_to}"
                                                                           if close_to != "wallet" else "")]})
            return
        req = _call(name, "openext", peer_id, sats, close_spk.hex() if close_spk else "", timeout=120)
        spk = bytes.fromhex(req["funding_spk"])
        if not common.is_p2mr_spk(spk):
            raise LockError(f"node returned a non-P2MR funding output {req['funding_address']}")
        plan = pqwallet.plan_pay(ctx, [Payment(spk, sats, f"{req['funding_address']} (channel funding)")],
                                 fee_rate=fee_rate)
        txid = plan["tx"].txid_hex
        opened = _call(name, "fundext", req["channel_id"], plan["tx"].serialize_without_witness().hex(),
                       timeout=600)
        if opened["funding_txid"] != txid:
            raise LockError(f"node committed to {opened['funding_txid']}, not the planned {txid}; nothing signed")
        # Commitments are signed both ways for this txid: now the funding transaction may be signed.
        res = pqwallet.sign_plan(ctx, plan, strict=False, title=f"channel funded from the P2MR wallet ({name})",
                                 extra={"channel_id": req["channel_id"],
                                        "funding_output": f"{txid}:{opened['funding_vout']} "
                                                          f"({sats} sats to {req['funding_address']})",
                                        "close_to": close_label})
    except LockError as e:
        sys.exit(f"error: {e}")
    except RuntimeError as e:  # the node refused (pqln control error)
        sys.exit(f"error from node {name}: {e}")
    res.setdefault("next", []).extend([
        f"the channel is usable after 1 confirmation: ./pqln cli {name} listchannels",
        f"close: ./pqln cli {name} close {req['channel_id']} pqc"])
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
    if cmd == "start" and rest:
        start(cfg, env, rest[0], rest[1:])
        return 0
    if cmd == "stop" and rest:
        stop(rest[0])
        return 0
    if cmd == "status":
        status()
        return 0
    if cmd == "node" and rest:
        name = rest[0]
        args = [py, "-m", "pqln.node", *node_argv(cfg, name, _saved_options(name, rest[1:]))]
    elif cmd == "cli" and len(rest) >= 2:
        args = [py, "-m", "pqln.cli", "--control", str(control_port(rest[0])), *rest[1:]]
    elif cmd == "fund" and len(rest) >= 2:
        fee_rate = 1.0
        if "--fee-rate" in rest:
            i = rest.index("--fee-rate")
            fee_rate = float(rest[i + 1])
            rest = rest[:i] + rest[i + 2:]
        dry_run = "--dry-run" in rest
        rest = [a for a in rest if a != "--dry-run"]
        fund(cfg, rest[0], int(rest[1]), fee_rate, dry_run)
        return 0
    elif cmd == "open" and len(rest) >= 3:
        rest, fee_rate = _opt(rest, "--fee-rate", "1")
        rest, close_to = _opt(rest, "--close-to", "wallet")
        rest, dry_run = _opt(rest, "--dry-run", False)
        open_from_wallet(cfg, rest[0], rest[1], int(rest[2]), float(fee_rate), close_to, dry_run)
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
