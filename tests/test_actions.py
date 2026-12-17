"""Offline tests of the dashboard's interactive actions, driven by scripted answers instead of curses."""
import json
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

    def __init__(self, forms=(), confirms=(), chooses=()):
        self.forms, self.confirms, self.chooses = list(forms), list(confirms), list(chooses)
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

    def choose(self, title, options):
        """Answers are option values, or a function picking one from the options."""
        a = self.chooses.pop(0)
        return a(options) if callable(a) else a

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

    def run_action(self, name, *args, forms=(), confirms=(), chooses=()):
        io = ScriptedIO(forms, confirms, chooses)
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
        res, _ = self.run_action("psbt_create", chooses=[("add", "pay"), ("settings",), ("review",)],
                                 forms=[{"to": to, "sats": "250000"},
                                        {"wallet": "wallet", "fee_rate": "1", "note": "move to savings"}],
                                 confirms=[True])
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

    def test_psbt_builder_with_lock_outputs(self):
        """One PSBT paying an address, a new address of a wallet, a new password lock and a new multisig, each
        lock with its own recovery leaf; broadcasting it records every lock's funding."""
        from shrincstx.locks import multisig
        pqwallet.create_wallet(self.ctx, "savings")
        to = common.wallet_lock(pqwallet.ctx_for(self.ctx, "savings")).address
        pw = {"name": "gift", "variant": "sig", "secret": "random", "rec_who": "key", "recovery": "2d",
              "sats": "60000"}
        ms = {"name": "board", "threshold": "2", "local": "3", "external": "", "kind": "shrincs",
              "rec_who": "holder", "recovery": "12h", "sats": "70000"}
        res, io = self.run_action(
            "psbt_create",
            chooses=[("add", "pay"), ("add", "mine"), ("add", "pwlock"), ("add", "multisig"), ("add", "pwlock"),
                     ("edit", 0), "amount", ("review",)],
            forms=[{"to": to, "sats": "40000"}, {"target": "savings", "label": "from psbt", "sats": "30000"},
                   pw, {**ms, "rec_who": "external"}, ms, {**pw, "name": "gift"}, None, {"sats": "45000"}],
            confirms=[True])
        self.assertIn("enter the outside recovery key", io.errors[0])
        self.assertIn("gift is already an output of this PSBT", io.errors[1])
        review = "\n".join(io.confirmed[0][1])
        self.assertIn("B: 1152 CSV DROP <new key gift-recovery> CHECKSIG", review)
        self.assertIn("B: 288 CSV DROP <holder> CHECKSIG", review)
        gift, board = common.Lock.load(self.ctx.cfg, "gift"), common.Lock.load(self.ctx.cfg, "board")
        self.assertEqual(gift.data["params"]["pending_psbt"], res["file"])
        self.assertEqual(gift.data["keys"]["recovery"]["id"], "gift-recovery")
        self.assertTrue(multisig.single_key_recovery(board))
        self.assertEqual(self.node.sent, [])

        self.run_action("psbt_sign", res["file"], confirms=[True, True])
        tx = tx_from_hex(self.node.sent[-1])
        outs = {bytes(o.scriptPubKey): o.nValue for o in tx.vout}
        self.assertEqual(outs[gift.spk], 60000)
        self.assertEqual(outs[board.spk], 70000)
        self.assertEqual(outs[self.node.address_spk(to)], 45000)
        self.assertEqual(len(tx.vout), 5)  # 4 outputs + change
        for name in ("gift", "board"):
            f = common.Lock.load(self.ctx.cfg, name).data["fundings"]
            self.assertEqual([x["txid"] for x in f], [tx.txid_hex])

    def test_recovery_leaf_variants_spend_with_the_right_key(self):
        from shrincstx import p2mr
        from shrincstx.locks import multisig
        pw = {"name": "pk", "variant": "sig", "secret": "random", "rec_who": "key", "recovery": "3", **self.FUND}
        self.run_action("new_pwlock", forms=[pw], confirms=[True, True])
        ms = {"name": "mh", "threshold": "1", "local": "2", "external": "", "kind": "shrincs", "rec_who": "holder",
              "recovery": "4", **self.FUND}
        self.run_action("new_multisig", forms=[ms], confirms=[True, True])
        outside = multisig.keygen(self.ctx, "outsider", out=os.path.join(self.tmp.name, "o.pub.json"))
        ext = {**pw, "name": "px", "rec_who": "external", "rec_key": outside["public_file"]}
        self.run_action("new_pwlock", forms=[ext], confirms=[True, True])
        for name, depth, action, form in (("pk", 3, "pwlock_recover", {"dest": "wallet"}),
                                          ("mh", 4, "multisig_spend", {"leaf": "B", "dest": "wallet"})):
            lock = common.Lock.load(self.ctx.cfg, name)
            f = lock.data["fundings"][0]
            sats, spk, _ = self.node.utxos[(f["txid"], f["vout"])]
            self.node.add_utxo(f["txid"], f["vout"], sats, spk, confirmations=depth)
            self.run_action(action, name, forms=[form], confirms=[True])
            tx = tx_from_hex(self.node.sent[-1])
            self.assertEqual(tx.vin[0].nSequence, depth)
            signer = {"pk": "pk-recovery", "mh": "mh-holder"}[name]
            stack = tx.wit.vtxinwit[0].scriptWitness.stack
            self.assertEqual(stack[-2], bytes(lock.leaf("B").script))
            spent = [p2mr.spent_output(sats, spk)]
            self.assertTrue(p2mr.verify_input_sig(self.ctx.keystore.pubkey(signer), stack[0], tx, spent, 0,
                                                  lock.leaf("B")))
        with self.assertRaisesRegex(common.LockError, "outside key"):
            self.run_action("pwlock_recover", "px")

    # ------------------------------------------------------------ locks
    FUND = {"wallet": "wallet", "sats": "200000", "fee_rate": "1"}

    def test_password_lock_random_create_fund_spend(self):
        form = {"name": "bounty", "variant": "sig", "secret": "random", "recovery": "5", **self.FUND}
        res, io = self.run_action("new_pwlock", forms=[form], confirms=[True, True])
        lock = common.Lock.load(self.ctx.cfg, "bounty")
        self.assertIn("funded with 200,000 sats", res["title"])
        self.assertIn("32 random bytes", "\n".join(io.confirmed[0][1]))
        fund_tx = tx_from_hex(self.node.sent[-1])
        vout = [i for i, o in enumerate(fund_tx.vout) if bytes(o.scriptPubKey) == lock.spk]
        self.assertEqual([fund_tx.vout[i].nValue for i in vout], [200_000])
        self.assertEqual(lock.data["fundings"][0]["txid"], fund_tx.txid_hex)
        # spend with the stored secret back into the wallet
        res, io = self.run_action("pwlock_spend", "bounty", forms=[{"source": "stored", "dest": "wallet"}],
                                  confirms=[True])
        tx = tx_from_hex(self.node.sent[-1])
        self.assertEqual(f"{tx.vin[0].prevout.hash:064x}", fund_tx.txid_hex)
        self.assertEqual([bytes(o.scriptPubKey) for o in tx.vout], [self.wallet.spk])
        self.assertIn("password becomes public", "\n".join(io.confirmed[0][1]))
        self.assertEqual(len(tx.wit.vtxinwit[0].scriptWitness.stack), 4)  # sig, pw, script, cb

    def test_password_lock_typed_checks_and_unfunded(self):
        base = {"name": "pw", "variant": "bare", "secret": "typed", "recovery": "1", "wallet": ""}
        _, io = self.run_action("new_pwlock", forms=[
            {**base, "password": "correct horse", "again": "correct hors"},
            {**base, "secret": "random", "password": "x"},
            {**base, "password": " correct horse ", "again": " correct horse "}], confirms=[True])
        self.assertIn("differ", io.errors[0])
        self.assertIn("only with", io.errors[1])
        confirm = "\n".join(io.confirmed[0][1])
        self.assertIn("competing spend", confirm)
        self.assertIn("guessed offline", confirm)
        self.assertEqual(self.node.sent, [])
        self.assertEqual(common.Lock.load(self.ctx.cfg, "pw").data["params"]["password_sha256"],
                         __import__("hashlib").sha256(b" correct horse ").hexdigest())  # spaces kept
        with self.assertRaisesRegex(common.LockError, "no unspent output"):
            self.run_action("pwlock_spend", "pw")
        self.run_action("fund_lock", "pw", forms=[{**self.FUND, "sats": "50000"}], confirms=[True])
        dest = segwit_addr.encode_segwit_address("tb", 1, b"\x42" * 32)
        _, io = self.run_action("pwlock_spend", "pw", forms=[
            {"password": "correct horse", "dest": "=addr", "to": dest},
            {"password": " correct horse ", "dest": "wallet", "to": dest},
            {"password": " correct horse ", "dest": "=addr", "to": dest, "sats": "10000"}], confirms=[True])
        self.assertIn("wrong password", io.errors[0])
        self.assertIn("a wallet takes everything", io.errors[1])
        self.assertIn("NOT quantum-safe", "\n".join(io.confirmed[0][1]))
        tx = tx_from_hex(self.node.sent[-1])
        self.assertEqual([o.nValue for o in tx.vout][0], 10_000)
        self.assertEqual(bytes(tx.vout[1].scriptPubKey), self.wallet.spk)
        self.assertEqual(len(tx.wit.vtxinwit[0].scriptWitness.stack), 3)  # pw, script, cb

    def test_password_lock_recover(self):
        form = {"name": "r", "variant": "sig", "secret": "random", "recovery": "3", **self.FUND}
        self.run_action("new_pwlock", forms=[form], confirms=[True, True])
        lock = common.Lock.load(self.ctx.cfg, "r")
        with self.assertRaisesRegex(common.LockError, "unlocks after 3 confirmations"):
            self.run_action("pwlock_recover", "r")
        f = lock.data["fundings"][0]
        sats, spk, _ = self.node.utxos[(f["txid"], f["vout"])]
        self.node.add_utxo(f["txid"], f["vout"], sats, spk, confirmations=3)
        self.run_action("pwlock_recover", "r", forms=[{"dest": "wallet"}], confirms=[True])
        tx = tx_from_hex(self.node.sent[-1])
        self.assertEqual(tx.vin[0].nSequence, 3)

    def test_new_password_lock_refuses_a_wallet_that_cannot_pay(self):
        form = {"name": "big", "variant": "sig", "secret": "random", "recovery": "5", **self.FUND}
        with self.assertRaises(actions.Cancelled):
            _, io = self.run_action("new_pwlock", forms=[{**form, "sats": "5000000"}, None])
        self.assertFalse(common.Lock.exists(self.ctx.cfg, "big"))

    def test_multisig_all_local_keys(self):
        form = {"name": "vault", "threshold": "2", "local": "3", "external": "", "kind": "shrincs",
                "recovery": "10", **self.FUND}
        res, io = self.run_action("new_multisig", forms=[{**form, "threshold": "4"}, form], confirms=[True, True])
        self.assertIn("at most the 3", io.errors[0])
        lock = common.Lock.load(self.ctx.cfg, "vault")
        self.assertEqual([lock.data["keys"][f"cosigner{i}"]["id"] for i in (1, 2, 3)],
                         ["vault-cosigner1", "vault-cosigner2", "vault-cosigner3"])
        self.assertIn("funded with 200,000 sats", res["title"])
        res, io = self.run_action("multisig_spend", "vault", forms=[{"leaf": "A", "dest": "wallet"}],
                                  confirms=[True, True])
        self.assertIn("vault-cosigner1, vault-cosigner2", "\n".join(io.confirmed[0][1]))
        tx = tx_from_hex(self.node.sent[-1])
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        self.assertEqual([len(x) > 0 for x in stack[:4]], [False, True, True, True])  # c3 empty, c2, c1, holder
        self.assertEqual(res["cosigners_signed"], [1, 2])

    def test_multisig_with_an_outside_cosigner(self):
        from shrincstx.keystore import Keystore
        from shrincstx.locks import multisig
        ks2 = Keystore(os.path.join(self.tmp.name, "carol.json"))
        pub = multisig.keygen(self.ctx, "carol", ks=ks2, out=os.path.join(self.tmp.name, "carol.pub.json"))
        form = {"name": "joint", "threshold": "2", "local": "1", "external": pub["public_file"], "kind": "shrincs",
                "recovery": "10", **self.FUND}
        self.run_action("new_multisig", forms=[form], confirms=[True, True])
        res, _ = self.run_action("multisig_spend", "joint", forms=[{"leaf": "A", "dest": "wallet"}], confirms=[True])
        self.assertIn("1 of 2 co-signature(s), waiting", res["title"])
        sent = len(self.node.sent)
        multisig.cosign(self.ctx, res["request"], "carol", ks=ks2, yes=True)
        lock = common.Lock.load(self.ctx.cfg, "joint")
        with open(res["request"]) as f:
            self.assertEqual(sorted(actions.Actions.request_signatures(lock, json.load(f))), [0, 1])
        res, io = self.run_action("multisig_continue", "joint", confirms=[True])
        self.assertEqual(len(io.confirmed), 1)  # nothing left to co-sign here: straight to finalize
        self.assertEqual(len(self.node.sent), sent + 1)
        self.assertEqual(res["cosigners_signed"], [1, 2])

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
