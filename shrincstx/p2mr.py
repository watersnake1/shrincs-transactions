"""P2MR helpers on top of the vendored test framework: trees, addresses, sighashes, witness checks."""
from test_framework import segwit_addr
from test_framework.key import TaggedHash
from test_framework.messages import CTxOut, ser_string
from test_framework.p2mr import (
    KEY_TYPE_SHRINCS,
    LEAF_VERSION_PQC,
    p2mr_construct,
    p2mr_control_block,
    p2mr_sighash,
)
from test_framework.script import (
    OPCODE_NAMES,
    SIGHASH_ALL,
    CScript,
    CScriptOp,
)

from . import keystore as ks
from .config import HRP

__all__ = [
    "LEAF_VERSION_PQC", "SIGHASH_ALL", "KEY_TYPE_SHRINCS", "build_tree", "address_of", "program_of_address",
    "control_block", "leaf_sighash", "sign_leaf", "verify_leaf_sig", "verify_input_sig", "key_version_of",
    "verify_control_block", "disasm",
]


def build_tree(leaves):
    """Build a P2MR output from named 0xc2 leaf scripts, e.g. [("A", script_a), ("B", script_b)].

    A P2MR tree must have at least two leaves: a one-leaf tree is spendable by anyone
    without running its script (reserved for soft forks)."""
    if len(leaves) < 2:
        raise ValueError("a P2MR tree needs at least two leaves")
    return p2mr_construct([(name, CScript(script), LEAF_VERSION_PQC) for name, script in leaves])


def address_of(tree):
    """bech32m address of witness v2 with the Merkle root as program: tb1z..."""
    return segwit_addr.encode_segwit_address(HRP, 2, tree.merkle_root)


def address_of_spk(spk):
    """tb1z address of a P2MR scriptPubKey (OP_2 <32 bytes>)."""
    spk = bytes(spk)
    if len(spk) != 34 or spk[:2] != b"\x52\x20":
        raise ValueError("not a P2MR scriptPubKey")
    return segwit_addr.encode_segwit_address(HRP, 2, spk[2:])


def program_of_address(address):
    ver, prog = segwit_addr.decode_segwit_address(HRP, address)
    if ver != 2 or prog is None or len(prog) != 32:
        raise ValueError(f"not a P2MR address: {address}")
    return bytes(prog)


def spk_of_program(program):
    return bytes([0x52, 0x20]) + bytes(program)  # OP_2 <32-byte merkle root>


def control_block(leaf):
    """Leaf version with the low bit set (0xc3), then the sibling hashes up to the root."""
    return p2mr_control_block(leaf)


def leaf_sighash(tx, spent_outputs, input_index, leaf, key_version=KEY_TYPE_SHRINCS, hash_type=SIGHASH_ALL):
    """BIP 341/342 script-path signature hash, where key_version is the key type byte (0x01 for SHRINCS).

    spent_outputs: one CTxOut per input of tx, in input order (amounts and scriptPubKeys)."""
    return p2mr_sighash(tx, spent_outputs, hash_type, input_index, leaf, key_version=key_version)


def sign_leaf(keystore, key_id, tx, spent_outputs, input_index, leaf, *, stateless=False, note="",
              expect_counter=False):
    """Sign input `input_index` through `leaf` with a keystore SHRINCS key.

    Returns (signature || SIGHASH_ALL, counter or None). The hash type byte is mandatory in 0xc2 leaves."""
    # key_version in the signature hash is the key type byte: 0x01 SHRINCS, 0x07 hybrid.
    msg = leaf_sighash(tx, spent_outputs, input_index, leaf, key_version=keystore.key_type(key_id))
    sig, ctr = keystore.sign(key_id, msg, stateless=stateless, note=note, expect_counter=expect_counter)
    full = sig + bytes([SIGHASH_ALL])
    if not verify_leaf_sig(keystore.pubkey(key_id), full, msg):
        raise RuntimeError("freshly made SHRINCS signature does not verify")
    return full, ctr


def key_version_of(typed_pubkey):
    """The signature hash's key_version for a typed 0xc2 key: its type byte."""
    return bytes(typed_pubkey)[0]


def verify_input_sig(typed_pubkey, sig_with_hashtype, tx, spent_outputs, input_index, leaf):
    """Check a signature for any typed key (SHRINCS or hybrid), computing the sighash for that key's type."""
    msg = leaf_sighash(tx, spent_outputs, input_index, leaf, key_version=key_version_of(typed_pubkey))
    return verify_leaf_sig(typed_pubkey, sig_with_hashtype, msg)


def verify_leaf_sig(typed_pubkey, sig_with_hashtype, msg):
    """Check a 0xc2 SHRINCS signature (with its trailing hash type byte) on a signature hash."""
    if not sig_with_hashtype or sig_with_hashtype[-1] != SIGHASH_ALL:
        return False
    return ks.verify(typed_pubkey, msg, sig_with_hashtype[:-1])


def leaf_hash(script, version=LEAF_VERSION_PQC):
    return TaggedHash("TapLeaf", bytes([version]) + ser_string(bytes(script)))


def verify_control_block(script, cb, program):
    """Recompute the Merkle root from a leaf script and control block; compare to the witness program."""
    cb = bytes(cb)
    if len(cb) < 1 or (len(cb) - 1) % 32 or cb[0] & 1 == 0:
        return False
    h = leaf_hash(script, cb[0] & 0xfe)
    for i in range(1, len(cb), 32):
        sib = cb[i:i + 32]
        h = TaggedHash("TapBranch", min(h, sib) + max(h, sib))
    return h == bytes(program)


def spent_output(amount_sats, spk):
    return CTxOut(int(amount_sats), CScript(bytes(spk)))


def disasm(script):
    """Human-readable script, abbreviating long pushes (keys, signatures)."""
    out = []
    for op, data, _ in CScript(bytes(script)).raw_iter():
        if data is not None:
            if len(data) == 49 and data[0] == KEY_TYPE_SHRINCS:
                out.append(f"<shrincs:{data[1:9].hex()}…>")
            elif len(data) == 147 and data[0] == 0x07:
                out.append(f"<hybrid:{data[1:9].hex()}…>")
            elif len(data) > 40:
                out.append(f"<{len(data)}B:{data[:8].hex()}…>")
            elif len(data) <= 4 and op != 0:
                out.append(str(int.from_bytes(data, "little")) if data[-1] & 0x80 == 0 else data.hex())
            else:
                out.append(data.hex())
        else:
            name = OPCODE_NAMES.get(CScriptOp(op), f"OP_UNKNOWN<{op:#x}>")
            out.append(name)
    return " ".join(out)
