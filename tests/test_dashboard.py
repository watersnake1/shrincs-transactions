"""Offline tests of the dashboard's data collection and text rendering (no curses, no node)."""
import json
import os
import sys
import unittest
from decimal import Decimal

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import FakeEsplora, FakeNode, make_ctx, tmpdir  # noqa: E402

from shrincstx import dashboard as dash  # noqa: E402
from shrincstx import pqln as pqln_mod  # noqa: E402
from shrincstx.locks import attest as at  # noqa: E402
from shrincstx.locks import common  # noqa: E402
from shrincstx.locks.common import Lock  # noqa: E402
from test_framework import segwit_addr  # noqa: E402

CLASSICAL = segwit_addr.encode_segwit_address("tb", 1, b"\x44" * 32)


class DashNode(FakeNode):
    """FakeNode with the read-only RPCs the dashboard uses."""

    def __init__(self, height=100):
        super().__init__()
        self.height = height
        self.classical = []

    def address_spk(self, address):
        return super().address_spk(address)

    def call(self, method, *params, wallet=None, named=False):
        if method == "getblockchaininfo":
            return {"blocks": self.height, "headers": self.height, "initialblockdownload": False}
        if method == "getnetworkinfo":
            return {"connections": 8, "subversion": "/Satoshi:32.1.0/"}
        if method == "getmempoolinfo":
            return {"size": 0}
        if method == "scantxoutset":
            wanted = {self.address_spk(d[5:-1]).hex() for d in params[1]}
            return {"unspents": [{"txid": t, "vout": v, "scriptPubKey": spk.hex(), "amount": Decimal(s) / 10**8,
                                  "height": self.height - conf + 1}
                                 for (t, v), (s, spk, conf) in self.utxos.items() if spk.hex() in wanted and conf > 0]}
        raise AssertionError(method)

    def wallet_call(self, method, *params):
        if method == "listunspent":
            return self.classical
        if method == "listreceivedbyaddress":
            return [{"address": u["address"], "amount": u["amount"]} for u in self.classical]
        raise AssertionError(method)


class TestDashboard(unittest.TestCase):
    def setUp(self):
        self.tmp = tmpdir()
        self.ctx = make_ctx(self.tmp.name)
        self.node = DashNode()
        self.ctx.node, self.ctx.esplora = self.node, FakeEsplora(self.node)
        self.wallet = common.wallet_lock(self.ctx)
        self._ln = pqln_mod.LN_DIR
        pqln_mod.LN_DIR = os.path.join(self.tmp.name, "ln")  # never the real nodes

    def tearDown(self):
        pqln_mod.LN_DIR = self._ln
        self.tmp.cleanup()

    def test_wallet_locks_and_classical(self):
        self.node.add_utxo("aa" * 32, 0, 1_000_000, self.wallet.spk, 700)
        self.node.add_utxo("bb" * 32, 1, 50_000, self.wallet.spk, 3)
        at.new(self.ctx, "id")
        vault = Lock.load(self.ctx.cfg, "id")
        self.node.add_utxo("cc" * 32, 0, 30_000, vault.spk, 2)
        self.node.classical = [{"address": CLASSICAL, "txid": "dd" * 32, "vout": 0, "amount": Decimal("0.0002"),
                                "confirmations": 1, "desc": "tr(...)"}]
        snap = dash.Collector(self.ctx).collect()
        self.assertEqual(snap["errors"], [])
        b = snap["balances"]
        self.assertEqual(b["p2mr_wallet_confirmed"], 1_050_000)
        self.assertEqual(b["locks"], 30_000)
        self.assertEqual(b["classical"], 20_000)
        self.assertEqual(b["total"], 1_100_000)
        old = [c for c in snap["p2mr"] if c["outpoint"] == "aa" * 32 + ":0"][0]
        self.assertIn("recovery open", old["status"])  # 700 confirmations > 576
        self.assertEqual([c["kind"] for c in snap["p2mr"]].count("P2MR wallet"), 2)
        self.assertEqual(snap["classical"][0]["type"], "P2TR")
        self.assertTrue(any("classical" in w for w in snap["warnings"]))
        roles = {a["role"]: a for a in snap["addresses"]}
        self.assertTrue(roles["P2MR wallet (receive here)"]["quantum_safe"])
        self.assertEqual(roles["P2MR wallet (receive here)"]["holding"], 1_050_000)
        self.assertFalse([a for a in snap["addresses"] if a["address"] == CLASSICAL][0]["quantum_safe"])
        text = dash.render_text(snap)
        for section in dash.VIEWS[1:]:
            self.assertIn(f"== {section}", text)
        json.dumps(snap)  # --json --once must serialise

    def test_unconfirmed_recorded_change(self):
        self.node.add_utxo("ee" * 32, 1, 77_000, self.wallet.spk, 0)  # in the mempool: scantxoutset misses it
        self.wallet.record_funding("ee" * 32, 1, 77_000, "change")
        snap = dash.Collector(self.ctx).collect()
        self.assertEqual(snap["balances"]["p2mr_wallet_unconfirmed"], 77_000)
        self.assertEqual(snap["p2mr"][0]["status"], "unconfirmed")

    def test_stopped_pqln_node_channels_from_files(self):
        ndir = os.path.join(pqln_mod.LN_DIR, "alice")
        os.makedirs(os.path.join(ndir, "channels"))
        with open(os.path.join(ndir, "pqln-ports.json"), "w") as f:
            json.dump({"peer": 39735, "control": 39736}, f)
        with open(os.path.join(ndir, "pqln-options.json"), "w") as f:
            json.dump(["--proposal", "hashcover"], f)
        cid = "ab" * 32
        with open(os.path.join(ndir, "channels", cid + ".json"), "w") as f:
            json.dump({"channel_id": cid, "peer_id": "cd" * 32, "state": "NORMAL", "proposal": "hashcover",
                       "is_opener": True, "funding_sat": 500_000, "funding_txid": "ff" * 32, "funding_vout": 0,
                       "funding_source": "external", "close_to": self.wallet.spk.hex(),
                       "snap": {"bal": {"opener": 490_000_000, "accepter": 10_000_000}, "htlcs": []}}, f)
        snap = dash.Collector(self.ctx).collect()
        node = snap["lightning"]["nodes"][0]
        self.assertEqual((node["name"], node["running"], node["proposal"]), ("alice", False, "hashcover"))
        ch = snap["lightning"]["channels"][0]
        self.assertEqual((ch["local"], ch["remote"], ch["close_to"]), (490_000, 10_000, "P2MR wallet (wallet)"))
        self.assertEqual(snap["balances"]["lightning_local"], 490_000)
        cols, rows, det, _ = dash.table(snap, "Lightning")
        self.assertEqual(rows[0][2], "NORMAL")
        self.assertIn("close", det(0)[-1])

    def test_named_wallets_addresses_and_psbts(self):
        from shrincstx import pqwallet, psbt
        pqwallet.create_wallet(self.ctx, "savings")
        pqwallet.new_address(self.ctx, label="shop")
        addr1 = pqwallet.addresses(self.ctx, self.wallet)[1]
        savings = common.wallet_lock(pqwallet.ctx_for(self.ctx, "savings"))
        self.node.add_utxo("aa" * 32, 0, 100_000, self.wallet.spk, 5)
        self.node.add_utxo("bb" * 32, 0, 40_000, addr1.spk, 2)
        self.node.add_utxo("cc" * 32, 0, 70_000, savings.spk, 1)
        ps, _ = psbt.create(self.ctx, [common.Payment(savings.spk, 20_000, savings.address)])
        psbt.save(self.ctx.cfg, ps)
        snap = dash.Collector(self.ctx).collect()
        self.assertEqual(snap["errors"], [])
        ws = {w["name"]: w for w in snap["wallets"]}
        self.assertEqual((ws["wallet"]["confirmed"], ws["wallet"]["coins"], len(ws["wallet"]["addresses"])),
                         (140_000, 2, 2))
        self.assertEqual((ws["savings"]["confirmed"], ws["savings"]["default"]), (70_000, False))
        self.assertEqual(snap["balances"]["p2mr_wallet_confirmed"], 210_000)
        at_addr = [c for c in snap["p2mr"] if c["outpoint"] == "bb" * 32 + ":0"][0]
        self.assertEqual((at_addr["name"], at_addr["kind"], at_addr["wallet"]), ("wallet", "wallet address #1", "wallet"))
        self.assertIn("label: shop", at_addr["details"])
        cols, rows, det, _ = dash.table(snap, "Wallets")
        self.assertEqual(rows[0][0], "wallet *")
        self.assertTrue(any("(shop)" in line for line in det(0)))
        cols, rows, det, items = dash.table(snap, "PSBTs")
        self.assertEqual((items[0]["status"], items[0]["wallet"], items[0]["txid"]), ("unsigned", "wallet", ps.txid))
        self.assertIn("Other P2MR wallets", [t for t, _ in dash.overview_lines(snap)])
        json.dumps(snap)

    def test_locks_view(self):
        from shrincstx.locks import multisig, pwlock
        pwlock.new(self.ctx, "bounty", "sig", random=True, recovery_blocks=10)
        pw = Lock.load(self.ctx.cfg, "bounty")
        pubs = [multisig.keygen(self.ctx, f"c{i}")["public_file"] for i in (1, 2)]
        multisig.new(self.ctx, "vault", pubs, 2, recovery_blocks=3)
        ms = Lock.load(self.ctx.cfg, "vault")
        self.node.add_utxo("aa" * 32, 0, 60_000, pw.spk, 12)
        self.node.add_utxo("bb" * 32, 0, 90_000, ms.spk, 1)
        multisig.prepare(self.ctx, "vault")
        snap = dash.Collector(self.ctx).collect()
        self.assertEqual(snap["errors"], [])
        lk = {x["name"]: x for x in snap["locks"]}
        self.assertEqual(set(lk), {"bounty", "vault"})  # wallets are not locks here
        self.assertEqual((lk["bounty"]["policy"], lk["bounty"]["confirmed"], lk["bounty"]["recovery"]),
                         ("password + owner sig", 60_000, "open"))
        self.assertEqual((lk["vault"]["policy"], lk["vault"]["recovery"]), ("holder + 2 of 2", "in 2 blk"))
        self.assertTrue(lk["vault"]["request"]["live"])
        self.assertEqual(lk["vault"]["request"]["signatures"], 0)
        cols, rows, det, items = dash.table(snap, "Locks")
        i = [x["name"] for x in items].index("vault")
        self.assertIn("0 of 2 co-signature(s)", det(i)[2])
        self.assertIn("Locks (P2MR: password, multisig, attest)", [t for t, _ in dash.overview_lines(snap)])
        self.assertIn("== Locks (2)", dash.render_text(snap))
        menu = dash.Dashboard(self.ctx)._lock_menu(lk["vault"])
        self.assertTrue(menu[0][0].startswith("Continue the signing request"))
        json.dumps(snap)

    def test_low_counters_and_retired_warnings(self):
        ks = self.ctx.keystore
        data = ks._read()
        data["keys"][self.wallet.key_id("main")]["next_counter"] = 60
        ks._write(data)
        snap = dash.Collector(self.ctx).collect()
        self.assertTrue(any("stx wallet rotate" in w for w in snap["warnings"]))
        self.assertEqual(snap["wallet"]["counters_left"], 5)

    def test_addr_kind(self):
        self.assertEqual(dash.addr_kind(self.wallet.address), ("P2MR", True))
        self.assertEqual(dash.addr_kind(CLASSICAL), ("P2TR", False))
        self.assertEqual(dash.addr_kind("tb1q" + "q" * 38)[1], False)


if __name__ == "__main__":
    unittest.main()
