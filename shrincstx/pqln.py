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
  ./pqln open NAME PEER SATS [--fee-rate R] [--close-to wallet|node|WALLET|TB1Z_ADDR] [--from WALLET] [--dry-run]
                                          open a channel funded in ONE transaction from this repo's
                                          P2MR wallet; closes pay back to it (--close-to wallet, default).
                                          PEER: a node_id or a local node's name (connected if needed)
  ./pqln close NAME CHANNEL [--force] [--to wallet|node|WALLET|TB1Z_ADDR]
                                          close a channel (cooperatively, or --force); --to first
                                          redirects this side's share (and sweeps) to that P2MR output
  ./pqln withdraw NAME [--to wallet|WALLET|TB1Z_ADDR] [--sats N] [--fee-rate R]
                                          move the node's own P2MR wallet coins (all, or N sats) to a
                                          P2MR output, by default this repo's P2MR wallet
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
# The frozen app bundles the pqln package itself (importable as is); a checkout has the submodule.
PQLN_DIR = getattr(sys, "_MEIPASS", None) if config.frozen() else os.path.join(ROOT, "external", "py-pqln")
FW_DIR = os.path.join(ROOT, "shrincstx", "vendor", "test_framework")
LAYOUT = os.path.join(config.app_home(), "pqln-layout") if config.is_app() else os.path.join(ROOT, ".pqln", "bitcoin-dev")
LN_DIR = os.environ.get("SHRINCSNET_LN_DIR") or os.path.join(config.data_root(), "ln")
BASE_PORT = 39735  # node k listens for peers on BASE_PORT + 10k and for control on the port after it
APP_BASE_PORT = 39935  # the installed app's nodes: a separate range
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
    if config.frozen():
        return dict(os.environ)  # the binary bundles pqln and the test framework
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
    base = APP_BASE_PORT if config.is_app() else BASE_PORT
    peer = next(base + 10 * k for k in range(100)
                if base + 10 * k not in used and _free(base + 10 * k) and _free(base + 10 * k + 1))
    ports = {"peer": peer, "control": peer + 1}
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w") as f:
        json.dump(ports, f)
    return ports


def _free(port):
    """Nothing listens on 127.0.0.1:port (another app or a node of a repository checkout)."""
    import socket
    with socket.socket() as sock:
        try:
            sock.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def _has(args, flag):
    return any(a == flag or a.startswith(flag + "=") for a in args)


def node_argv(cfg, name, extra):
    """pqln.node arguments for SHRINCSnet; anything in `extra` overrides the defaults."""
    ports = _ports(name)
    defaults = [
        ("--datadir", os.path.join(LN_DIR, name)),
        ("--network", "signet"),
        ("--bitcoin-datadir", cfg.datadir or os.path.expanduser("~/.bitcoin")),
        ("--rpcport", _conf_value(cfg, "rpcport") or str(getattr(cfg, "rpcport", None) or SIGNET_RPCPORT)),
        ("--peer-port", str(ports["peer"])),
        ("--control-port", str(ports["control"])),
    ]
    if not getattr(cfg, "app", False):
        defaults.append(("--wallet", cfg.wallet))  # the app has no bitcoind wallet (pqln runs --pq-wallet)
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


class PqlnError(RuntimeError):
    pass


def node_names():
    """Every pqln node set up under ln/ (running or not)."""
    return sorted(n for n in os.listdir(LN_DIR) if os.path.exists(_node_file(n, "pqln-ports.json"))) \
        if os.path.isdir(LN_DIR) else []


def _pid(name):
    """PID of node NAME if it is running (checked against /proc, so a stale pid file is ignored)."""
    try:
        with open(_node_file(name, "pqln.pid")) as f:
            pid = int(f.read())
        with open(f"/proc/{pid}/cmdline", "rb") as f:
            cmd = f.read().split(b"\0")
    except (OSError, ValueError):
        return None
    marker = b"pqln.node" in cmd or b"_pqln-node" in cmd  # python -m pqln.node, or the frozen app
    return pid if marker and os.path.join(LN_DIR, name).encode() in cmd else None


def _call(name, method, *params, timeout=10):
    if PQLN_DIR not in sys.path:
        sys.path.insert(0, PQLN_DIR)
    from pqln.cli import call  # stdlib only
    return call(control_port(name), method, *params, timeout=timeout)


def _node_cmd():
    return [sys.executable, "_pqln-node"] if config.frozen() else [sys.executable, "-m", "pqln.node"]


def start_node(cfg, env, name, extra, seed_hex=None, wait=60):
    """Start node NAME in the background and wait for its control port; returns getinfo. seed_hex: the node
    seed, passed over a pipe (--seed-fd) so it is never written in ln/NAME. Raises PqlnError."""
    if _pid(name):
        raise PqlnError(f"{name} is already running (pid {_pid(name)})")
    extra = _saved_options(name, extra)
    for which in ("peer", "control"):
        if not _free(_ports(name)[which]):
            raise PqlnError(f"port {_ports(name)[which]} ({which}) of {name} is in use by another program; "
                            f"edit {_node_file(name, 'pqln-ports.json')}")
    args = [*_node_cmd(), *node_argv(cfg, name, extra)]
    pass_fds, wfd = (), None
    if seed_hex:
        rfd, wfd = os.pipe()
        args += ["--seed-fd", str(rfd)]
        pass_fds = (rfd,)
    log = open(_node_file(name, "stdout.log"), "ab")
    proc = subprocess.Popen(args, cwd=PQLN_DIR or None, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                            start_new_session=True, pass_fds=pass_fds)  # keeps running after this shell exits
    if seed_hex:
        os.close(rfd)
        with os.fdopen(wfd, "w") as w:
            w.write(seed_hex + "\n")
    with open(_node_file(name, "pqln.pid"), "w") as f:
        f.write(str(proc.pid))
    for _ in range(wait * 2):
        if proc.poll() is not None:
            raise PqlnError(f"{name} exited at start (code {proc.returncode}); see {_node_file(name, 'node.log')}")
        try:
            info = _call(name, "getinfo")
        except OSError:
            time.sleep(0.5)
            continue
        if seed_hex:
            import hashlib
            expect = hashlib.sha256(bytes.fromhex(seed_hex) + b"pqln/node_id").hexdigest()
            if info.get("node_id") != expect:
                raise PqlnError(f"another node answers on {name}'s control port {control_port(name)}")
        return info
    raise PqlnError(f"{name} did not answer on its control port; see {_node_file(name, 'node.log')}")


APP_NODE = "main"


def app_seed(ks, name):
    """The app's Lightning node seed: random, kept encrypted in the keystore (never in ln/NAME)."""
    import secrets
    key = f"ln-seed-{name}"
    v = ks.get_secret(key)
    if v is None:
        v = secrets.token_hex(32)
        ks.put_secret(key, v)
    return v


def app_start(ctx, name=APP_NODE, proposal=None):
    """Start the app's Lightning node (if it is not running): --pq-wallet, seed over a pipe."""
    if _pid(name):
        return _call(name, "getinfo")
    extra = ["--pq-wallet"] + (["--proposal", proposal] if proposal else [])
    return start_node(ctx.cfg, setup(ctx.cfg), name, extra, seed_hex=app_seed(ctx.keystore, name))


def start(cfg, env, name, extra):
    try:
        info = start_node(cfg, env, name, extra)
    except PqlnError as e:
        sys.exit(str(e))
    print(f"{name} running (pid {_pid(name)}): node_id {info['node_id']}, proposal {info['proposal']}, "
          f"peers on {info['peer_port']}, control on {control_port(name)}; log {_node_file(name, 'node.log')}")


def stop_node(name):
    """SIGTERM node NAME and wait for it; True if it stopped."""
    pid = _pid(name)
    if not pid:
        return True
    os.kill(pid, signal.SIGTERM)
    for _ in range(40):
        if not _pid(name):
            return True
        time.sleep(0.25)
    return False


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
    names = node_names()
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


def _port(name, which):
    path = os.path.join(LN_DIR, name, "pqln-ports.json")
    if not os.path.exists(path):
        raise PqlnError(f"no pqln node {name!r}: start it with ./pqln start {name} --proposal hashcover")
    with open(path) as f:
        return json.load(f)[which]


def control_port(name):
    return _port(name, "control")


def _ctx(cfg, dry_run=False, wallet=None):
    from . import pqwallet
    from .locks.common import Ctx
    return pqwallet.ctx_for(Ctx(cfg, as_json=False, dry_run=dry_run, stateless=False,
                                broadcast_via=cfg.broadcast), wallet)


def fund(ctx, name, sats, fee_rate):
    """Pay node NAME's P2MR address from the P2MR wallet (change returns to the wallet)."""
    from . import pqwallet
    from .locks.common import Payment

    addr = _call(name, "pqaddress", timeout=120)["address"]
    spk = ctx.node.address_spk(addr)
    res = pqwallet.pay(ctx, [Payment(spk, sats, f"{addr} (pqln node {name})")], fee_rate=fee_rate,
                       title=f"funded pqln node {name} from the P2MR wallet")
    res.setdefault("next", []).append("pqln counts confirmed coins only: wait one block before `open`")
    return res


def _opt(rest, flag, default=None):
    """Pop `flag VALUE` (or a bare `flag` if default is a bool) from rest."""
    if flag not in rest:
        return rest, default
    i = rest.index(flag)
    if isinstance(default, bool):
        return rest[:i] + rest[i + 1:], True
    return rest[:i] + rest[i + 2:], rest[i + 1]


def resolve_dest(ctx, dest, node=None):
    """(scriptPubKey or None, label) for a destination of channel or node-wallet coins:
    "wallet" = ctx's P2MR wallet, "node" = the node's own P2MR wallet (None), a wallet name, or a tb1z address."""
    from .locks import common
    from .locks.common import Lock
    if dest in (None, "", "wallet"):
        w = common.wallet_lock(ctx)
        return w.spk, f"P2MR wallet ({w.name}) {w.address}"
    if dest == "node":
        return None, f"node {node}'s own P2MR wallet"
    if not dest.startswith("tb1") and Lock.exists(ctx.cfg, dest):
        lk = Lock.load(ctx.cfg, dest)
        if lk.type not in common.WALLET_TYPES:
            raise PqlnError(f"{dest} is a {lk.type} lock, not a P2MR wallet")
        return lk.spk, f"P2MR wallet ({lk.name}) {lk.address}"
    spk = ctx.node.address_spk(dest)
    common.require_p2mr(spk, "the destination")
    return spk, dest


def node_ids():
    """{node_id: name} of the local nodes that are running."""
    out = {}
    for n in node_names():
        if _pid(n):
            try:
                out[_call(n, "getinfo")["node_id"]] = n
            except (OSError, RuntimeError):
                pass
    return out


def resolve_peer(peer):
    """A node_id, or a local node's name -> its node_id."""
    if peer in node_names():
        if not _pid(peer):
            raise PqlnError(f"node {peer} is not running: ./pqln start {peer}")
        return _call(peer, "getinfo")["node_id"]
    if len(peer) != 64:
        raise PqlnError(f"{peer!r} is neither a node_id (64 hex) nor a local pqln node")
    return peer


def ensure_connected(name, peer_id):
    """Connect node NAME to a local peer if it is not connected (nodes do not reconnect after a restart)."""
    if peer_id in _call(name, "getinfo")["peers"]:
        return False
    local = node_ids().get(peer_id)
    if local is None:
        raise PqlnError(f"{name} is not connected to {peer_id[:16]}…: ./pqln cli {name} connect HOST PORT")
    _call(name, "connect", "127.0.0.1", _port(local, "peer"), timeout=30)
    return True


def plan_open(ctx, name, peer, sats, fee_rate=1.0, close_to="wallet"):
    """Check a channel open funded from ctx's P2MR wallet; nothing is negotiated or signed.
    Returns the preview the confirmation shows; open_channel() then carries it out."""
    from . import pqwallet
    from .locks import common
    from .locks.common import Payment

    if not _pid(name):
        raise PqlnError(f"node {name} is not running: ./pqln start {name}")
    peer_id = resolve_peer(peer)
    wallet = common.wallet_lock(ctx)
    close_spk, close_label = resolve_dest(ctx, close_to, name)
    stand_in = bytes([0x52, 0x20]) + bytes(32)  # same size as the channel's P2MR funding output
    plan = pqwallet.plan_pay(ctx, [Payment(stand_in, sats, "channel funding")], fee_rate=fee_rate)
    peer_name = node_ids().get(peer_id)
    return {"node": name, "peer_id": peer_id, "peer": peer_name or peer_id[:16] + "…", "sats": int(sats),
            "fee_rate": float(fee_rate), "close_spk": close_spk, "close_label": close_label,
            "wallet": wallet.name, "wallet_address": wallet.address,
            "spends": [f"{u.outpoint} ({u.sats:,} sats{', ' + u.lock.name if u.lock else ''})" for u in plan["coins"]],
            "fee": plan["fee"], "change": sum(u.sats for u in plan["coins"]) - sats - plan["fee"]}


def preview_lines(op):
    return [f"node {op['node']} opens a {op['sats']:,} sat channel with {op['peer']}",
            f"funded in one transaction from P2MR wallet ({op['wallet']}) {op['wallet_address']}",
            "spends " + "; ".join(op["spends"]),
            f"fee about {op['fee']:,} sats at {op['fee_rate']:g} sat/vB; change {op['change']:,} sats back to the wallet",
            f"when the channel closes, {op['node']}'s share goes to {op['close_label']}",
            "order: negotiate, sign both commitments for the funding txid, then sign and broadcast it"]


def open_channel(ctx, op, progress=lambda text: None):
    """A channel whose funding transaction spends ctx's P2MR wallet directly (pqln openext/fundext).

    1. openext: the nodes negotiate and the node returns the channel's funding address;
    2. plan the payment to it and hand the unsigned transaction to the node (fundext): the nodes
       exchange commitment signatures for its txid, so the channel can always be closed;
    3. only then sign it with the wallet's SHRINCS key, check it with testmempoolaccept and broadcast it."""
    from . import pqwallet
    from .locks import common
    from .locks.common import LockError, Payment

    name = op["node"]
    if ensure_connected(name, op["peer_id"]):
        progress(f"connected {name} to {op['peer']}")
    progress("negotiating the channel (openext)…")
    req = _call(name, "openext", op["peer_id"], op["sats"], op["close_spk"].hex() if op["close_spk"] else "",
                timeout=120)
    spk = bytes.fromhex(req["funding_spk"])
    if not common.is_p2mr_spk(spk):
        raise LockError(f"node returned a non-P2MR funding output {req['funding_address']}")
    plan = pqwallet.plan_pay(ctx, [Payment(spk, op["sats"], f"{req['funding_address']} (channel funding)")],
                             fee_rate=op["fee_rate"])
    txid = plan["tx"].txid_hex
    progress("exchanging commitment signatures for the funding txid (fundext)…")
    opened = _call(name, "fundext", req["channel_id"], plan["tx"].serialize_without_witness().hex(), timeout=600)
    if opened["funding_txid"] != txid:
        raise LockError(f"node committed to {opened['funding_txid']}, not the planned {txid}; nothing signed")
    progress("signing the funding transaction with the wallet's SHRINCS key…")
    # Commitments are signed both ways for this txid: now the funding transaction may be signed.
    res = pqwallet.sign_plan(ctx, plan, strict=False, title=f"channel of {name} funded from P2MR wallet ({op['wallet']})",
                             extra={"channel_id": req["channel_id"],
                                    "funding_output": f"{txid}:{opened['funding_vout']} "
                                                      f"({op['sats']} sats to {req['funding_address']})",
                                    "close_to": op["close_label"]})
    res.setdefault("next", []).extend([
        f"the channel is usable after 1 confirmation: ./pqln cli {name} listchannels",
        f"close: ./pqln close {name} {req['channel_id'][:16]}"])
    return res


def channel(name, cid):
    rows = [c for c in _call(name, "listchannels", timeout=20) if c["channel_id"].startswith(cid)]
    if len(rows) != 1:
        raise PqlnError(f"{'no' if not rows else 'more than one'} channel of {name} matches {cid!r}")
    return rows[0]


def close_channel(ctx, name, cid, *, force=False, dest=None, progress=lambda text: None):
    """Close a channel: cooperatively (one transaction paying both sides) or by force (this node's
    commitment; its outputs are swept after the CSV delay). dest first redirects this side's share and sweeps."""
    if not _pid(name):
        raise PqlnError(f"node {name} is not running: ./pqln start {name}")
    ch = channel(name, cid)
    cid = ch["channel_id"]
    res = {"title": f"{'force-closed' if force else 'closed'} channel {cid[:16]}… of {name}", "channel_id": cid}
    if dest is not None:
        spk, label = resolve_dest(ctx, dest, name)
        _call(name, "setcloseto", cid, spk.hex() if spk else "", timeout=20)
        res["pays"] = label
        progress(f"{name}'s share will go to {label}")
    if force:
        progress("broadcasting the commitment transaction…")
        r = _call(name, "forceclose", cid, timeout=300)
        res.update(commitment_txid=r["txid"], vsize=r.get("vsize"),
                   next=[f"after the CSV delay, node {name} sweeps its outputs automatically (to the same destination)",
                         report_confirmation()])
        res["links"] = {"tx": ctx.cfg.tx_url(r["txid"])}
    else:
        if ensure_connected(name, ch["peer_id"]):
            progress("reconnected to the peer")
        progress("negotiating the cooperative close…")
        r = _call(name, "close", cid, "pqc", timeout=300)
        res.update(closing_txid=r["closing_txid"], vsize=r.get("vsize"), next=[report_confirmation()])
        res["links"] = {"tx": ctx.cfg.tx_url(r["closing_txid"])}
        _record_close(ctx, r["closing_txid"])
    return res


def report_confirmation():
    from . import report
    return report.confirmation_hint()


def _record_close(ctx, txid):
    """Note close outputs that pay our P2MR wallets, so they are spendable before the explorer sees them."""
    from . import pqwallet
    from .locks import common
    tx = pqwallet._fetch_tx(ctx, txid)
    if tx is not None:
        common.record_outputs(ctx, tx)


def withdraw(ctx, name, dest="wallet", sats=None, fee_rate=None):
    """Move coins out of node NAME's own P2MR wallet to a P2MR output (default: ctx's P2MR wallet)."""
    if not _pid(name):
        raise PqlnError(f"node {name} is not running: ./pqln start {name}")
    spk, label = resolve_dest(ctx, dest, name)
    if spk is None:
        raise PqlnError("withdraw needs a destination other than the node's own wallet")
    params = [spk.hex(), str(sats) if sats else "all"] + ([str(int(fee_rate))] if fee_rate else [])
    r = _call(name, "withdraw", *params, timeout=300)
    _record_close(ctx, r["txid"])
    return {"title": f"moved {r['sat']:,} sats from node {name}'s P2MR wallet", "to": label, "txid": r["txid"],
            "fee": f"{r['fee_sat']} sats, {r['vsize']} vB, {r['inputs']} input(s)",
            "links": {"tx": ctx.cfg.tx_url(r["txid"])}, "next": [report_confirmation()]}


def _cli(f):
    """Run a library call for the command line: errors become an exit message, results are printed."""
    from . import report
    from .keystore import KeystoreError
    from .locks.common import LockError
    from .node import NodeError
    try:
        res = f()
    except (PqlnError, LockError, NodeError, KeystoreError, ValueError) as e:
        sys.exit(f"error: {e}")
    except RuntimeError as e:  # the node refused (pqln control error)
        sys.exit(f"error from the node: {e}")
    except OSError as e:
        sys.exit(f"error: node not reachable: {e}")
    if res is not None:
        report.emit(res)


def _open_cli(cfg, rest):
    rest, fee_rate = _opt(rest, "--fee-rate", "1")
    rest, close_to = _opt(rest, "--close-to", "wallet")
    rest, wallet = _opt(rest, "--from", None)
    rest, dry_run = _opt(rest, "--dry-run", False)
    ctx = _ctx(cfg, dry_run, wallet)
    name, peer, sats = rest[0], rest[1], int(rest[2])

    def go():
        op = plan_open(ctx, name, peer, sats, float(fee_rate), close_to)
        if dry_run:
            return {"title": "channel funding preview (dry run): nothing negotiated or signed",
                    "preview": preview_lines(op),
                    "next": [f"./pqln open {name} {peer} {sats}" + (f" --close-to {close_to}" if close_to != "wallet"
                                                                    else "")]}
        return open_channel(ctx, op, progress=lambda t: print(t, file=sys.stderr))
    _cli(go)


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
        try:
            args = [py, "-m", "pqln.cli", "--control", str(control_port(rest[0])), *rest[1:]]
        except PqlnError as e:
            sys.exit(str(e))
    elif cmd == "fund" and len(rest) >= 2:
        rest, fee_rate = _opt(rest, "--fee-rate", "1")
        rest, dry_run = _opt(rest, "--dry-run", False)
        rest, wallet = _opt(rest, "--from", None)
        _cli(lambda: fund(_ctx(cfg, dry_run, wallet), rest[0], int(rest[1]), float(fee_rate)))
        return 0
    elif cmd == "open" and len(rest) >= 3:
        _open_cli(cfg, rest)
        return 0
    elif cmd == "close" and len(rest) >= 2:
        rest, force = _opt(rest, "--force", False)
        rest, dest = _opt(rest, "--to", None)
        _cli(lambda: close_channel(_ctx(cfg), rest[0], rest[1], force=force, dest=dest,
                                   progress=lambda t: print(t, file=sys.stderr)))
        return 0
    elif cmd == "withdraw" and rest:
        rest, dest = _opt(rest, "--to", "wallet")
        rest, sats = _opt(rest, "--sats", None)
        rest, fee_rate = _opt(rest, "--fee-rate", None)
        _cli(lambda: withdraw(_ctx(cfg), rest[0], dest, int(sats) if sats else None,
                              float(fee_rate) if fee_rate else None))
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
