"""The app's own SHRINCSnet node: the bundled bitcoind, pruned, in the app home.

    prune=550, no txindex     about 1 GB of disk; every block is still fully validated (P2MR, SHRINCS,
                              HashCover), so the wallet trusts no server for which coins exist
    rpc 127.0.0.1:38532       cookie authentication; p2p 38533, outbound only (listen=0)
    no bitcoind wallet        coins live in P2MR outputs, signed by this app's keystore

It keeps running after the UI quits (it holds no secrets), so the next start is already in sync.
"""
import os
import subprocess
import time

from . import config
from .node import Node, NodeError

PRUNE_MIB = 550


def conf_text(cfg):
    lines = [
        "# Written by shrincs-wallet. Changes are kept; delete this file to get the defaults back.",
        "signet=1",
        "server=1",
        f"prune={PRUNE_MIB}",
        "listen=0",
        "",
        "[signet]",
    ]
    lines += [f"{k}={v}" for k, v in config.SIGNET_PARAMS.items()]
    lines += [
        f"rpcport={cfg.rpcport}",
        "rpcbind=127.0.0.1",
        "rpcallowip=127.0.0.1",
        f"port={cfg.p2pport}",
        "",
    ]
    return "\n".join(lines)


def ensure_conf(cfg):
    """Write bitcoin.conf on first use; returns its path."""
    os.makedirs(cfg.datadir, mode=0o700, exist_ok=True)
    if not os.path.exists(cfg.conf):
        with open(cfg.conf, "w") as f:
            f.write(conf_text(cfg))
    return cfg.conf


def _bitcoind(cfg):
    path = os.path.join(cfg.bin_dir, "bitcoind")
    if not os.path.exists(path):
        raise NodeError(f"bitcoind not found in {cfg.bin_dir}")
    return path


def info(cfg):
    """getblockchaininfo plus 'synced', or None if the node does not answer."""
    try:
        i = Node(cfg).call("getblockchaininfo")
    except (NodeError, OSError):
        return None
    if not isinstance(i, dict):
        return None
    i["synced"] = (not i.get("initialblockdownload", True)) and i.get("headers", 0) - i.get("blocks", 0) <= 1
    try:
        i["peers"] = int(Node(cfg).call("getconnectioncount"))
    except (NodeError, ValueError):
        i["peers"] = None
    return i


def running(cfg):
    return info(cfg) is not None


def start(cfg, wait=30):
    """Start bitcoind (if it is not running) and wait until its RPC answers. Returns getblockchaininfo."""
    if not cfg.managed_node:
        return info(cfg)
    ensure_conf(cfg)
    i = info(cfg)
    if i:
        return i
    r = subprocess.run([_bitcoind(cfg), f"-datadir={cfg.datadir}", f"-conf={cfg.conf}", "-daemonwait"],
                       capture_output=True, text=True, timeout=120)
    if r.returncode != 0:
        raise NodeError(f"bitcoind did not start: {(r.stderr or r.stdout).strip()}")
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        i = info(cfg)
        if i:
            return i
        time.sleep(0.5)
    raise NodeError(f"bitcoind started but its RPC does not answer; see {os.path.join(cfg.datadir, 'signet', 'debug.log')}")


def stop(cfg):
    Node(cfg).call("stop")


def progress_line(i):
    """One line for the UI: 'synced at 12345 (8 peers)' or 'syncing 41% (5000/12345 blocks)'."""
    if not i:
        return "node not running"
    peers = f", {i['peers']} peer(s)" if i.get("peers") is not None else ""
    if i["synced"]:
        return f"synced at block {i['blocks']}{peers}"
    blocks, headers = i.get("blocks", 0), i.get("headers", 0)
    if not headers:
        return f"looking for peers and block headers{peers}"
    return f"syncing {100 * blocks / headers:.0f}% ({blocks}/{headers} blocks{peers})"


def fee_rate(cfg, target=6, fallback=1.0):
    """sat/vB from estimatesmartfee, else the fallback (a test network usually has no estimate)."""
    try:
        r = Node(cfg).call("estimatesmartfee", target)
        if isinstance(r, dict) and r.get("feerate"):
            return max(1.0, float(r["feerate"]) * 100_000)  # BTC/kvB -> sat/vB
    except NodeError:
        pass
    return fallback
