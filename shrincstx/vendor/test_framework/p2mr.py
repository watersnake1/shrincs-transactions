#!/usr/bin/env python3
# Copyright (c) 2026-present The Bitcoin Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test-only construction and signing of Pay-to-Merkle-Root (P2MR, BIP 360) outputs

See doc/p2mr-pqc.md for the rules.

WARNING: the signers here are slow, deterministic and keep no durable signing
state. Do not use them for anything but tests."""
from collections import namedtuple
import hashlib

from .crypto import p521, shrincs
from .key import (
    ORDER as SECP256K1_ORDER,
    compute_xonly_pubkey as secp256k1_xonly_pubkey,
    sign_schnorr as secp256k1_sign_schnorr,
)
from .script import (
    CScript,
    OP_2,
    OP_CHECKSIG,
    TaprootSignatureHash,
    taproot_tree_helper,
)

# Leaf versions of P2MR.
LEAF_VERSION_PQC = 0xc2
LEAF_VERSION_ECC = 0xc4

# Types of public keys in the PQC leaf version: their first byte.
KEY_TYPE_SHRINCS = 0x01
KEY_TYPE_HYBRID = 0x03
KEY_TYPE_HYBRID_SECP256K1 = 0x07

# The key_version of the signature message for a P-521+secp256k1 key (98 bytes) of
# the ECC leaf version. A P-521 key (66 bytes) has key_version 0.
ECC_KEY_VERSION_HYBRID_SECP256K1 = 0x06
ECC_KEY_SIZE = 66
ECC_KEY_HYBRID_SECP256K1_SIZE = 66 + 32

SECP256K1_SIGNATURE_SIZE = 64

MAX_PQC_SCRIPT_ELEMENT_SIZE = 6000

# A P2MRInfo object has the following fields:
# - scriptPubKey: the scriptPubKey (witness v2 CScript)
# - leaves: a dict of name -> TaprootLeafInfo-like objects for all known leaves
# - merkle_root: the script tree's Merkle root
P2MRInfo = namedtuple("P2MRInfo", "scriptPubKey,leaves,merkle_root")
P2MRLeafInfo = namedtuple("P2MRLeafInfo", "script,version,merklebranch,leaf_hash")


def p2mr_construct(scripts):
    """Construct a P2MR output from a tree of scripts.

    scripts has the structure that taproot_construct takes, with
    (name, script, leaf version) tuples as leaves."""
    ret, h = taproot_tree_helper(scripts)
    leaves = dict((name, P2MRLeafInfo(script, version, merklebranch, leaf)) for name, version, script, merklebranch, leaf in ret)
    return P2MRInfo(CScript([OP_2, h]), leaves, h)


def p2mr_control_block(leaf):
    """The control block of a leaf: its version with the lowest bit set, then its Merkle branch."""
    return bytes([leaf.version | 1]) + leaf.merklebranch


def p2mr_sighash(tx, spent_utxos, hash_type, input_index, leaf, *, key_version=0, **kwargs):
    """The signature message of a spend through a leaf: that of BIP 342, where
    key_version is the type of the public key in the PQC leaf version."""
    kwargs.setdefault("codeseparator_pos", 0xffffffff)
    return TaprootSignatureHash(tx, spent_utxos, hash_type, input_index, scriptpath=True, leaf_script=leaf.script, leaf_ver=leaf.version, key_version=key_version, **kwargs)


class ShrincsKey:
    """A SHRINCS key pair with its signing state, the number of stateful signatures made."""

    def __init__(self, seed, *, balanced=False, depth=8):
        self.structure = bytes([int(balanced), depth])
        result = shrincs.shrincs_keygen(hashlib.sha384(seed).digest(), self.structure)
        assert isinstance(result, tuple)
        self.seckey, self.pubkey = result
        self.counter = 0

    def sign(self, msg, *, stateless=False):
        """Sign msg with an empty context, statefully unless asked or out of leaves."""
        counter = None
        if not stateless:
            counter = self.counter
            self.counter += 1
        sig = shrincs.shrincs_sign(msg, b"", self.seckey, counter, None)
        assert isinstance(sig, bytes)
        return sig


def generate_secp256k1_key(seed):
    """Derive a (secret key, x-only public key) pair of secp256k1 from a seed, deterministically."""
    d = int.from_bytes(hashlib.sha256(b"P2MR test secp256k1 key" + seed).digest(), "big") % (SECP256K1_ORDER - 1) + 1
    seckey = d.to_bytes(32, "big")
    return seckey, secp256k1_xonly_pubkey(seckey)[0]


def sign_secp256k1(seckey, msg, aux=None):
    """A BIP 340 signature (64 bytes) of msg, with zero auxiliary randomness unless given."""
    return secp256k1_sign_schnorr(seckey, msg, aux=aux)


def pqc_shrincs_pubkey(shrincs_key):
    """The public key, as in a script of the PQC leaf version, of a SHRINCS key."""
    return bytes([KEY_TYPE_SHRINCS]) + shrincs_key.pubkey


def pqc_hybrid_pubkey(shrincs_key, p521_pubkey):
    """The public key, as in a script of the PQC leaf version, of a SHRINCS key and a P-521 key."""
    return bytes([KEY_TYPE_HYBRID]) + shrincs_key.pubkey + p521_pubkey


def pqc_hybrid_secp256k1_pubkey(shrincs_key, p521_pubkey, secp256k1_pubkey):
    """The public key, as in a script of the PQC leaf version, of a SHRINCS key, a P-521
    key and a secp256k1 x-only key (type 0x07, 147 bytes): strongest first."""
    assert len(p521_pubkey) == p521.PUBKEY_SIZE and len(secp256k1_pubkey) == 32
    return bytes([KEY_TYPE_HYBRID_SECP256K1]) + shrincs_key.pubkey + p521_pubkey + secp256k1_pubkey


def ecc_hybrid_secp256k1_pubkey(p521_pubkey, secp256k1_pubkey):
    """The public key, as in a script of the ECC leaf version, of a P-521 key and a
    secp256k1 x-only key (98 bytes, typed by its size)."""
    assert len(p521_pubkey) == p521.PUBKEY_SIZE and len(secp256k1_pubkey) == 32
    return p521_pubkey + secp256k1_pubkey


def sign_pqc_shrincs(shrincs_key, sighash, hash_type, **kwargs):
    """A signature for a SHRINCS public key of the PQC leaf version."""
    return shrincs_key.sign(sighash, **kwargs) + bytes([hash_type])


def sign_pqc_hybrid(shrincs_key, p521_seckey, sighash, hash_type, **kwargs):
    """A signature for a hybrid public key of the PQC leaf version: a P-521
    signature, then a SHRINCS signature that covers it."""
    p521_sig = p521.sign_schnorr(p521_seckey, sighash)
    return p521_sig + shrincs_key.sign(sighash + p521_sig, **kwargs) + bytes([hash_type])


def sign_pqc_hybrid_secp256k1(shrincs_key, p521_seckey, secp256k1_seckey, sighash, hash_type, **kwargs):
    """A signature for a SHRINCS+P-521+secp256k1 public key (type 0x07) of the PQC leaf
    version. The signatures go weakest first, and each signs the signature message
    followed by the signatures before it:

        secp_sig    = BIP340(sighash)
        p521_sig    = P521Schnorr(sighash || secp_sig)
        shrincs_sig = SHRINCS(sighash || secp_sig || p521_sig)
        signature   = secp_sig || p521_sig || shrincs_sig || hash_type

    sighash is that of key_version KEY_TYPE_HYBRID_SECP256K1."""
    secp_sig = sign_secp256k1(secp256k1_seckey, sighash)
    p521_sig = p521.sign_schnorr(p521_seckey, sighash + secp_sig)
    return secp_sig + p521_sig + shrincs_key.sign(sighash + secp_sig + p521_sig, **kwargs) + bytes([hash_type])


def sign_ecc(p521_seckey, sighash, hash_type=0):
    """A signature for a P-521 public key (66 bytes) of the ECC leaf version."""
    return p521.sign_schnorr(p521_seckey, sighash) + (bytes([hash_type]) if hash_type else b"")


def sign_ecc_hybrid_secp256k1(p521_seckey, secp256k1_seckey, sighash, hash_type=0):
    """A signature for a P-521+secp256k1 public key (98 bytes) of the ECC leaf version:

        secp_sig  = BIP340(sighash)
        p521_sig  = P521Schnorr(sighash || secp_sig)
        signature = secp_sig || p521_sig [|| hash_type, if not SIGHASH_DEFAULT]

    sighash is that of key_version ECC_KEY_VERSION_HYBRID_SECP256K1."""
    secp_sig = sign_secp256k1(secp256k1_seckey, sighash)
    return secp_sig + p521.sign_schnorr(p521_seckey, sighash + secp_sig) + (bytes([hash_type]) if hash_type else b"")


def p2mr_tripwire_script(p521_pubkey):
    """The Tripwire scriptPubKey for a P-521 public key, and its leaf."""
    script = CScript([p521_pubkey, OP_CHECKSIG])
    info = p2mr_construct([("a", script, LEAF_VERSION_ECC), ("b", script, LEAF_VERSION_ECC)])
    return info.scriptPubKey, info.leaves["a"]
