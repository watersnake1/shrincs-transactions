"""Offline tests of `stx post`: prompts, previews, and the OP_RETURN transactions it builds."""
import io
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from fakes import tmpdir  # noqa: E402
from test_attest import chain_ctx  # noqa: E402

from shrincstx import envelope as env  # noqa: E402
from shrincstx import post  # noqa: E402
from shrincstx.locks import attest as at  # noqa: E402
from shrincstx.locks import common  # noqa: E402
from shrincstx.locks.common import Lock, LockError  # noqa: E402
from test_framework.messages import tx_from_hex  # noqa: E402


def console(*answers, interactive=True):
    return post.Console(inp=io.StringIO("".join(a + "\n" for a in answers)), err=io.StringIO(),
                        interactive=interactive)


def funded_vault(ctx, name="id-p", sats=200_000):
    at.new(ctx, name)
    lk = Lock.load(ctx.cfg, name)
    ctx.node.fund(lk.spk, sats)
    return lk


def fund_wallet(ctx, sats=500_000):
    ctx.node.fund(common.wallet_lock(ctx).spk, sats)


class TestPost(unittest.TestCase):
    def test_vault_post_from_menu(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            lk = funded_vault(ctx)
            con = console("", "gm from SHRINCSnet", "y")  # default pick = the funded vault
            res = post.run(ctx, con=con)
            tx = tx_from_hex(res["tx_hex"])
            _, d = env.from_tx(tx)
            self.assertEqual(d["text"], "gm from SHRINCSnet")
            self.assertEqual(bytes(tx.vout[0].scriptPubKey), lk.spk)  # change back to the vault
            self.assertEqual(res["message"], "gm from SHRINCSnet")
            out = con.err.getvalue()
            self.assertIn("About to post", out)
            self.assertIn("stateful counter 0", out)
            v = at.verify(ctx, tx.txid_hex, expect_vault=lk.address)  # raises unless every check passes
            self.assertEqual(v["payload"]["text"], "gm from SHRINCSnet")

    def test_decline_signs_nothing(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            lk = funded_vault(ctx)
            res = post.run(ctx, vault=lk.name, con=console("hello", "n"))
            self.assertIn("cancelled", res["title"])
            self.assertEqual(ctx.keystore.next_counter(lk.key_id("vault")), 0)
            self.assertEqual(ctx.node.sent, [])

    def test_long_message_reprompts(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            lk = funded_vault(ctx)
            con = console("x" * 74, "n", "short", "y")  # decline the large OP_RETURN, then retype
            res = post.run(ctx, vault=lk.name, con=con)
            self.assertEqual(res["message"], "short")
            self.assertIn("over the standard 73", con.err.getvalue())

    def test_large_when_accepted(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            lk = funded_vault(ctx)
            res = post.run(ctx, vault=lk.name, con=console("y" * 120, "y", "y"))
            self.assertTrue(env.from_tx(tx_from_hex(res["tx_hex"]))[1]["large"])

    def test_wallet_posts_plain_text(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            fund_wallet(ctx)
            w = common.wallet_lock(ctx)
            res = post.run(ctx, con=console("w", "héllo", "y"))
            tx = tx_from_hex(res["tx_hex"])
            self.assertEqual(env.op_return_data(bytes(tx.vout[-1].scriptPubKey)), "héllo".encode())
            self.assertEqual(bytes(tx.vout[0].scriptPubKey), w.spk)
            self.assertEqual(len(tx.vout), 2)

    def test_new_vault_from_menu(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            fund_wallet(ctx)
            res = post.run(ctx, con=console("n", "fresh", "n", "50000", "y", "first post", "y"))
            lk = Lock.load(ctx.cfg, "fresh")
            self.assertEqual(lk.type, "attest")
            tx = tx_from_hex(res["tx_hex"])
            self.assertEqual(env.from_tx(tx)[1]["text"], "first post")
            self.assertEqual(len(ctx.node.sent), 2)  # funding, then the post spending it

    def test_non_interactive(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            lk = funded_vault(ctx)
            with self.assertRaises(LockError):
                post.run(ctx, vault=lk.name, con=console("piped", interactive=False))  # no --yes
            with self.assertRaises(LockError):
                post.run(ctx, yes=True, con=console("piped", interactive=False))      # no --vault/--wallet
            res = post.run(ctx, vault=lk.name, yes=True, con=console("from a pipe", interactive=False))
            self.assertEqual(res["message"], "from a pipe")

    def test_underfunded_vault(self):
        with tmpdir() as t:
            ctx = chain_ctx(t)
            lk = funded_vault(ctx, sats=400)
            with self.assertRaises(LockError):
                post.run(ctx, vault=lk.name, con=console("hi", "y"))
            self.assertEqual(ctx.keystore.next_counter(lk.key_id("vault")), 0)


if __name__ == "__main__":
    unittest.main()
