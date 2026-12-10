"""bitcoin-cli wrapper for the local SHRINCSnet node."""
import json
import os
import subprocess
from decimal import Decimal


class NodeError(RuntimeError):
    pass


def btc(sats):
    return f"{Decimal(sats) / Decimal(100_000_000):.8f}"


class Node:
    def __init__(self, cfg):
        self.cfg = cfg
        self.cli_path = os.path.join(cfg.bin_dir, "bitcoin-cli")

    def _base(self):
        args = [self.cli_path, "-signet"]
        if self.cfg.datadir:
            args.append(f"-datadir={self.cfg.datadir}")
        if self.cfg.conf:
            args.append(f"-conf={self.cfg.conf}")
        return args

    def call(self, method, *params, wallet=None, named=False):
        """Run one RPC; JSON params are encoded, strings passed as-is (named=True: "key=value" strings).
        Returns parsed JSON or text."""
        args = self._base()
        if wallet:
            args.append(f"-rpcwallet={wallet}")
        if named:
            args.append("-named")
        args.append("-stdin")  # large hex arguments go over stdin, not argv
        args.append(method)
        stdin = "\n".join(p if isinstance(p, str) else json.dumps(p) for p in params)
        r = subprocess.run(args, input=stdin, capture_output=True, text=True)
        if r.returncode != 0:
            raise NodeError(f"{method}: {r.stderr.strip() or r.stdout.strip()}")
        out = r.stdout.strip()
        try:
            return json.loads(out, parse_float=Decimal)
        except json.JSONDecodeError:
            return out

    def wallet_call(self, method, *params):
        return self.call(method, *params, wallet=self.cfg.wallet)

    # --- convenience wrappers ---
    def testmempoolaccept(self, tx_hex):
        return self.call("testmempoolaccept", [tx_hex])[0]

    def sendrawtransaction(self, tx_hex):
        return self.call("sendrawtransaction", tx_hex)

    def getrawtransaction(self, txid, verbose=True):
        return self.call("getrawtransaction", txid, 2 if verbose else 0)

    def gettxout(self, txid, vout):
        r = self.call("gettxout", txid, vout, True)
        return r or None

    def decodescript(self, script_hex):
        return self.call("decodescript", script_hex)

    def address_spk(self, address):
        """scriptPubKey bytes of any address the node understands (including tb1z P2MR)."""
        info = self.call("validateaddress", address)
        if not info.get("isvalid"):
            raise NodeError(f"invalid address: {address}")
        return bytes.fromhex(info["scriptPubKey"])

    def new_wallet_address(self, kind="bech32m"):
        return self.wallet_call("getnewaddress", "", kind)

    def block_height(self):
        return int(self.call("getblockcount"))
