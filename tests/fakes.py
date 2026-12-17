"""Offline stand-ins for the node and explorer, so lock commands can run in unit tests.

FakeNode accepts every transaction in testmempoolaccept (real consensus checks happen in the
live signet runs); tests still verify signatures and Merkle paths locally."""
import atexit
import os
import shutil
import sys
import tempfile
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import shrincstx  # noqa: E402,F401
from shrincstx import config  # noqa: E402
from shrincstx.keystore import Keystore  # noqa: E402
from shrincstx.locks.common import Ctx  # noqa: E402
from test_framework import segwit_addr  # noqa: E402


class FakeNode:
    def __init__(self):
        self.utxos = {}       # (txid, vout) -> (sats, spk bytes, confirmations)
        self.accepted = []    # tx hex passed to testmempoolaccept
        self.sent = []        # tx hex passed to sendrawtransaction
        self._n = 0

    def add_utxo(self, txid, vout, sats, spk, confirmations=1):
        self.utxos[(txid, vout)] = (sats, bytes(spk), confirmations)

    def gettxout(self, txid, vout):
        u = self.utxos.get((txid, vout))
        if not u:
            return None
        return {"value": Decimal(u[0]) / Decimal(100_000_000), "scriptPubKey": {"hex": u[1].hex()},
                "confirmations": u[2]}

    def call(self, method, *params, wallet=None, named=False):
        if method == "scantxoutset":
            want = {bytes.fromhex(d[4:-1]) for d in params[1]}  # raw(<hex>)
            return {"success": True, "unspents": [
                {"txid": t, "vout": v, "scriptPubKey": k.hex(), "amount": Decimal(s) / Decimal(100_000_000),
                 "height": 1} for (t, v), (s, k, _) in self.utxos.items() if k in want]}
        if method == "getbestblockhash":  # changes whenever the coins do, like a new block would
            import hashlib
            return hashlib.sha256(repr(sorted(self.utxos.items())).encode()).hexdigest()
        raise AttributeError(f"FakeNode has no RPC {method}")

    def testmempoolaccept(self, tx_hex):
        self.accepted.append(tx_hex)
        return {"allowed": True}

    def sendrawtransaction(self, tx_hex):
        from test_framework.messages import tx_from_hex
        self.sent.append(tx_hex)
        return tx_from_hex(tx_hex).txid_hex

    def address_spk(self, address):
        hrp = "tb"
        ver, prog = segwit_addr.decode_segwit_address(hrp, address)
        if ver is None:
            raise ValueError(f"invalid address: {address}")
        return bytes([0x50 + ver if ver else 0, len(prog)]) + bytes(prog)

    def new_wallet_address(self, kind="bech32m"):
        self._n += 1
        return segwit_addr.encode_segwit_address("tb", 1, bytes([self._n]) * 32)


class FakeEsplora:
    def __init__(self, node):
        self.node = node

    def utxos(self, address):
        spk = self.node.address_spk(address)
        return [{"txid": t, "vout": v, "value": s, "status": {"confirmed": True, "block_height": 1}}
                for (t, v), (s, k, _) in self.node.utxos.items() if k == spk]

    def broadcast(self, tx_hex):
        return self.node.sendrawtransaction(tx_hex)


def _bare_ctx(tmpdir, dry_run=False, stateless=False):
    cfg = config.load()
    cfg.keys_dir = os.path.join(tmpdir, "keys")
    cfg.keystore = os.path.join(cfg.keys_dir, "shrincs-keystore.json")
    cfg.locks_dir = os.path.join(tmpdir, "locks")
    cfg.p2mr_wallet = "wallet"
    node = FakeNode()
    return Ctx(cfg, dry_run=dry_run, stateless=stateless, node=node, esplora=FakeEsplora(node),
               keystore=Keystore(cfg.keystore))


_TEMPLATE = None


def _wallet_template():
    """A P2MR wallet (keys + lock file) made once per test run and copied into each test's folder."""
    global _TEMPLATE
    if _TEMPLATE is None:
        from shrincstx import pqwallet
        d = tempfile.mkdtemp(prefix="stx-wallet-template-")
        atexit.register(shutil.rmtree, d, True)
        pqwallet.init(_bare_ctx(d))
        _TEMPLATE = d
    return _TEMPLATE


def make_ctx(tmpdir, dry_run=False, stateless=False, wallet=True):
    """A Ctx whose keys/ and locks/ live in tmpdir, with fake node and explorer, and (by default) a P2MR wallet."""
    if wallet:
        for sub in ("keys", "locks"):
            shutil.copytree(os.path.join(_wallet_template(), sub), os.path.join(tmpdir, sub), dirs_exist_ok=True)
    return _bare_ctx(tmpdir, dry_run, stateless)


def tmpdir():
    return tempfile.TemporaryDirectory()
