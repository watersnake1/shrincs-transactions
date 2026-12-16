"""Offline tests of the dashboard's interactive actions, driven by scripted answers instead of curses."""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import tmpdir  # noqa: E402
from test_attest import chain_ctx  # noqa: E402

from shrincstx import actions, pqln, pqwallet, psbt  # noqa: E402
from shrincstx.locks import common  # noqa: E402
from shrincstx.node import NodeError  # noqa: E402
from test_framework import segwit_addr  # noqa: E402
from test_framework.messages import tx_from_hex  # noqa: E402


class ScriptedIO:
    """Answers forms and confirmations from lists; records what the user would have seen."""

    def __init__(self, forms=(), confirms=()):
        self.forms, self.confirms = list(forms), list(confirms)
        self.errors, self.confirmed, self.shown, self.progressed = [], [], [], []

    def form(self, title, fields, values=None, error=None, intro=()):
        if error:
            self.errors.append(error)
        answer = self.forms.pop(0)
        if answer is None:
            return None
        v = dict(values or {})
        v.update(answer)
        return v

    def confirm(self, title, lines):
        self.confirmed.append((title, list(lines)))
        return self.confirms.pop(0)

    def show(self, title, lines):
        self.shown.append((title, list(lines)))

    def progress(self, text):
        self.progressed.append(text)


class TestActions(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.ctx = chain_ctx(self.tmp.name)
        self.node = self.ctx.node
        self.wallet = common.wallet_lock(self.ctx)

        def no_bridge_wallet(*a, **k):
            raise NodeError("no bitcoind wallet in this test")
        self.node.wallet_call = no_bridge_wallet
        self.node.fund(self.wallet.spk, 800_000)

    def tearDown(self):
        self.tmp.cleanup()

    def run_action(self, name, *args, forms=(), confirms=()):
        io = ScriptedIO(forms, confirms)
        return getattr(actions.Actions(self.ctx, io), name)(*args), io

    def test_new_wallet_reasks_until_valid(self):
        res, io = self.run_action("new_wallet", forms=[{"name": "9bad"}, {"name": "wallet"},
                                                       {"name": "savings", "kind": "hybrid", "recovery": "10"}])
        self.assertEqual(len(io.errors), 2)
        self.assertIn("exists already", io.errors[1])
        s = common.wallet_lock(pqwallet.ctx_for(self.ctx, "savings"))
        self.assertEqual(self.ctx.keystore.kind(s.key_id("main")), "hybrid")
        self.assertEqual(s.data["recovery_blocks"], 10)
        self.assertEqual(res["address"], s.address)

    def test_cancel_raises_cancelled(self):
        with self.assertRaises(actions.Cancelled):
            self.run_action("new_wallet", forms=[None])

    def test_new_address(self):
        res, _ = self.run_action("new_address", forms=[{"wallet": "wallet", "label": "donations"}])
        lk = pqwallet.addresses(self.ctx, self.wallet)[1]
        self.assertEqual((res["address"], lk.data["params"]["label"]), (lk.address, "donations"))

    def test_send_confirm_then_decline(self):
        dest = segwit_addr.encode_segwit_address("tb", 1, b"\x42" * 32)  # P2TR: allowed, but flagged
        form = {"wallet": "wallet", "to": dest, "sats": "100,000", "fee_rate": "1"}
        before = self.ctx.keystore.next_counter("wallet-main")
        with self.assertRaises(actions.Cancelled):
            self.run_action("send", forms=[form], confirms=[False])
        self.assertEqual((self.node.sent, self.ctx.keystore.next_counter("wallet-main")), ([], before))
        res, io = self.run_action("send", forms=[{**form, "sats": "abc"}, form], confirms=[True])
        self.assertIn("amount", io.errors[0])
        lines = "\n".join(io.confirmed[0][1])
        self.assertIn("NOT quantum-safe", lines)
        self.assertIn("counter(s)", lines)
        tx = tx_from_hex(self.node.sent[-1])
        self.assertEqual(tx.vout[0].nValue, 100_000)
        self.assertEqual(res["txid"], tx.txid_hex)

    def test_psbt_create_sign_broadcast(self):
        pqwallet.create_wallet(self.ctx, "savings")
        to = common.wallet_lock(pqwallet.ctx_for(self.ctx, "savings")).address
        res, _ = self.run_action("psbt_create", forms=[{"wallet": "wallet", "to": to, "sats": "250000",
                                                        "fee_rate": "1", "note": "move to savings"}])
        path = res["file"]
        self.assertEqual(self.node.sent, [])
        res, io = self.run_action("psbt_sign", path, confirms=[True, True])
        self.assertIn("1 SHRINCS counter", io.confirmed[0][1][-1])
        self.assertEqual(len(self.node.sent), 1)
        ps, _ = psbt.load(self.ctx.cfg, path)
        self.assertEqual(ps.status(), "broadcast")
        self.assertEqual(res["txid"], ps.txid)
        with self.assertRaisesRegex(common.LockError, "nothing to sign"):
            self.run_action("psbt_sign", path, confirms=[True])

    def test_psbt_import_and_delete(self):
        to = common.wallet_lock(self.ctx).address
        ps, _ = psbt.create(self.ctx, [common.Payment(self.node.address_spk(to), 50_000, to)])
        res, _ = self.run_action("psbt_import", forms=[{"text": ps.to_base64()}])
        self.assertTrue(os.path.exists(res["file"]))
        self.run_action("psbt_delete", res["file"], confirms=[True])
        self.assertFalse(os.path.exists(res["file"]))

    def test_close_channel_to_a_chosen_wallet(self):
        pqwallet.create_wallet(self.ctx, "savings")
        calls = []
        orig = pqln.close_channel
        pqln.close_channel = lambda ctx, node, cid, **kw: calls.append((node, cid, kw["force"], kw["dest"])) or \
            {"title": "closed"}
        try:
            ch = {"node": "alice", "peer": "bob", "channel_id": "ab" * 32, "state": "NORMAL", "local": 490_000,
                  "capacity": 500_000, "close_to": "alice's pqln wallet", "close_to_wallet": None}
            _, io = self.run_action("ln_close", ch, forms=[{"how": "coop", "dest": "savings"}], confirms=[True])
            self.assertEqual(calls, [("alice", "ab" * 32, False, "savings")])
            self.assertIn("P2MR wallet (savings)", "\n".join(io.confirmed[0][1]))
            # keep the current destination: no setcloseto
            ch["close_to_wallet"] = "wallet"
            self.run_action("ln_close", ch, forms=[{"how": "force", "dest": ""}], confirms=[True])
            self.assertEqual(calls[-1], ("alice", "ab" * 32, True, None))
            with self.assertRaisesRegex(pqln.PqlnError, "nothing to close"):
                self.run_action("ln_close", {**ch, "state": "CLOSING"})
        finally:
            pqln.close_channel = orig

    def test_resolve_dest(self):
        pqwallet.create_wallet(self.ctx, "savings")
        spk, label = pqln.resolve_dest(self.ctx, "savings", "alice")
        self.assertEqual(spk, common.wallet_lock(pqwallet.ctx_for(self.ctx, "savings")).spk)
        self.assertEqual(pqln.resolve_dest(self.ctx, "node", "alice"), (None, "node alice's own P2MR wallet"))
        self.assertEqual(pqln.resolve_dest(self.ctx, "wallet")[0], self.wallet.spk)
        with self.assertRaises(common.LockError):  # coins we keep stay in P2MR
            pqln.resolve_dest(self.ctx, segwit_addr.encode_segwit_address("tb", 1, b"\x42" * 32))


if __name__ == "__main__":
    unittest.main()


class TestPqlnWrappers(unittest.TestCase):
    """close_channel / withdraw / open's reconnect, against a fake control port."""

    def setUp(self):
        self.tmp = tmpdir()
        self.ctx = chain_ctx(self.tmp.name)
        self.calls = []
        self.peers = {"alice": [], "bob": []}
        self.saved = (pqln._call, pqln._pid, pqln.node_names, pqln._port)
        ids = {"alice": "aa" * 32, "bob": "bb" * 32}
        cid = "cc" * 32

        def call(name, method, *params, timeout=10):
            self.calls.append((name, method) + params)
            if method == "getinfo":
                return {"node_id": ids[name], "peers": self.peers[name]}
            if method == "connect":
                self.peers[name].append(ids["bob"])
                return {"node_id": ids["bob"]}
            if method == "listchannels":
                return [{"channel_id": cid, "peer_id": ids["bob"], "state": "NORMAL"}]
            if method == "setcloseto":
                return {"channel_id": cid, "close_to": params[1]}
            if method == "close":
                return {"closing_txid": "dd" * 32, "vsize": 495}
            if method == "forceclose":
                return {"txid": "ee" * 32, "vsize": 495}
            if method == "withdraw":
                return {"txid": "ff" * 32, "sat": 1000, "fee_sat": 300, "vsize": 280, "inputs": 1}
            raise AssertionError(method)
        pqln._call, pqln._pid = call, lambda n: 1
        pqln.node_names = lambda: ["alice", "bob"]
        pqln._port = lambda n, which: {"bob": 39745}[n]

    def tearDown(self):
        pqln._call, pqln._pid, pqln.node_names, pqln._port = self.saved
        self.tmp.cleanup()

    def methods(self):
        return [c[1] for c in self.calls if c[1] not in ("getinfo", "listchannels")]

    def test_close_reconnects_and_redirects(self):
        pqwallet.create_wallet(self.ctx, "savings")
        res = pqln.close_channel(self.ctx, "alice", "cccc", dest="savings")
        self.assertEqual(self.methods(), ["setcloseto", "connect", "close"])
        spk = common.wallet_lock(pqwallet.ctx_for(self.ctx, "savings")).spk.hex()
        self.assertIn(("alice", "setcloseto", "cc" * 32, spk), self.calls)
        self.assertIn(("alice", "connect", "127.0.0.1", 39745), self.calls)
        self.assertEqual(res["closing_txid"], "dd" * 32)
        self.calls.clear()
        res = pqln.close_channel(self.ctx, "alice", "cc", force=True, dest="node")
        self.assertEqual(self.methods(), ["setcloseto", "forceclose"])  # back to the node's wallet: empty spk
        self.assertIn(("alice", "setcloseto", "cc" * 32, ""), self.calls)
        self.assertEqual(res["commitment_txid"], "ee" * 32)

    def test_withdraw_to_wallet(self):
        res = pqln.withdraw(self.ctx, "bob", "wallet", None, 2)
        w = common.wallet_lock(self.ctx)
        self.assertIn(("bob", "withdraw", w.spk.hex(), "all", "2"), self.calls)
        self.assertIn("1,000 sats", res["title"])
        with self.assertRaises(pqln.PqlnError):
            pqln.withdraw(self.ctx, "bob", "node")
