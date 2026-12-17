# shrincstx — PQSB transaction types on SHRINCSnet, with native SHRINCS signatures

`shrincstx` builds, signs, checks and broadcasts three kinds of post-quantum Bitcoin
transactions on **SHRINCSnet** (<https://shrincsnet.com>), a public Bitcoin signet that runs a
prototype soft fork with:

- **P2MR** outputs (Pay-to-Merkle-Root, witness v2, `tb1z…` addresses), and
- **SHRINCS** signatures, a stateful hash-based post-quantum scheme, checked by `OP_CHECKSIG`
  inside script leaves of version `0xc2`.

The three transaction types are ported from the `pytools/` folder of
[PQSB](https://github.com/watersnake1/PQSB):

| Type | PQSB tool | What it does |
|---|---|---|
| `pwlock` | `pwlock.py` | Coins locked to a password (SHA-256 preimage). The password can be required alone or together with a key. |
| `attest` | `pqsb_attest.py` | A vault that publishes signed statements in an `OP_RETURN`. Each statement can name the next vault, forming a rotating identity. Optionally hybrid keys (§10). |
| `multisig` | `pqsb_multisig.py` | A holder plus k of n co-signers, with a prepare → cosign → finalize flow and co-signer policies. Optionally hybrid keys (§10). |

> Test coins only. The SHRINCSnet consensus code is unreviewed and its rules may change.
> In a repository checkout keys are plaintext JSON unless you run `stx keystore encrypt`; the installed
> app always encrypts them. Do not use any of this with real bitcoin.

---

## 0. The installable wallet: `shrincs-wallet`

The same code ships as a wallet anyone can install. It is one program whose entry point is the curses
UI:

```sh
scripts/build_release.sh x86_64 --deb     # or aarch64, or all
# dist/shrincs-wallet-<version>-linux-x86_64.tar.gz   (./install.sh, no root)
# dist/shrincs-wallet_<version>_amd64.deb
# dist/SHA256SUMS
```

[docs/USER_GUIDE.md](docs/USER_GUIDE.md) is the guide for people who install it. What the app adds to
the repository tools:

| | Repository checkout (`./stx`) | Installed app (`shrincs-wallet`) |
|---|---|---|
| Files | `keys/`, `locks/`, `ln/`, `psbts/` in the repository | `~/.local/share/shrincs-wallet/` (`SHRINCSNET_HOME`) |
| Settings | `.env` | `config.env` in the app home, written by the app |
| Node | yours, full, with `txindex` | its own bundled bitcoind, **pruned** (`prune=550`, no txindex), ports 38532/38533, started and kept running by the app |
| bitcoind wallet | a classical bridge wallet | none: coins go straight to P2MR |
| Keystore | plaintext v1 (or encrypted with `stx keystore encrypt`) | **encrypted** v2: scrypt + AES-256-GCM, unlocked once per session, locks itself when idle |
| Keys | random per key | default wallet keys derive from a **24-word phrase** (BIP39); others random |
| Coins found by | explorer + node | the node alone (`scantxoutset`, cached per block) |
| Lightning | `./pqln start NAME` | one node (`main`), started with the app; its seed lives in the keystore and reaches it over a pipe |
| First run | `stx wallet init` | the setup wizard: create, restore from words, or restore from a backup file |

How the app is put together:

- `shrincstx/app.py`: the entry point.
  - `shrincs-wallet` runs the wizard on first start, then unlocks, starts the node (and Lightning)
    and opens the dashboard.
  - `shrincs-wallet cli …` runs every `stx` command, and `shrincs-wallet ln …` runs every `./pqln`
    command.
  - The hidden `_pqln-node` runs py-pqln inside the frozen binary.
- `shrincstx/config.py`: dev and app modes and the app home.
- `shrincstx/keystore.py`: the version 2 encrypted keystore. Counters stay readable, so reserving
  one before a signature is still a small fsynced write.
- `shrincstx/seed.py`: the recovery phrase and key derivation.
- `shrincstx/restore.py`: finds a phrase's wallet generations with `scantxoutset`. Generations it
  finds come back as retired wallets whose keys sign statelessly. New coins go to a fresh
  generation a few past the highest one seen, so no one-time counter can be used twice.
- `shrincstx/backup.py`: the encrypted export of what the phrase cannot rebuild: locks, extra
  wallets, PSBTs and channel state. An imported backup signs statelessly only.
- `shrincstx/managed_node.py` and `shrincstx/chain.py`: the pruned node, and coin discovery
  without the explorer.
- `shrincstx/wizard.py`: the first-run flow.
- The PSBT builder in `shrincstx/actions.py` (`p`): any number of outputs (payments, new addresses
  of your wallets, new password locks, new multisig locks), each lock with a configurable recovery
  leaf.
- `packaging/` and `scripts/build_release.sh`:
  - PyInstaller (one folder, not one file, so bitcoind is not unpacked on every start), built in
    Docker `ubuntu:24.04` for the bundled bitcoind's glibc 2.38+;
  - bitcoind downloaded and checked against the SHA256 pinned in `scripts/release.env`;
  - smoke-tested, then packed as a tarball and a `.deb`.

Recovery leaves, which are also on the command line:

- `stx pwlock new … --recovery owner|key|external [--recovery-pubkey K]`
- `stx multisig new … --recovery cosigners|holder|key|external [--recovery-pubkey K]`
- `stx multisig recover NAME`, for a one-key leaf B.

## 1. Why this is much smaller than PQSB

Stock Bitcoin script cannot check a post-quantum signature, so PQSB builds a one-time,
hash-based "introspection signature" out of standard opcodes. That machinery includes:

- about 113 HASH160 commitments;
- four ECDSA "gates" per position;
- `OP_CODESEPARATOR` chaining;
- grinding `nLockTime`/`nSequence` on a GPU until the transaction digests fall near committed
  secrets;
- a 2.6 KB script, spendable only once.

SHRINCSnet checks SHRINCS signatures natively. A post-quantum check is just
`<49-byte SHRINCS key> OP_CHECKSIG`, so the security now comes from the **construction of the
transaction and its script tree**, not from tricks inside the script:

| PQSB machinery | Here |
|---|---|
| HASH160 commitments, ECDSA gates, `OP_CODESEPARATOR` chain | One `OP_CHECKSIG` on a SHRINCS key |
| Grinding `nLockTime`/`nSequence` (GPU/CPU solver) | None; sign the BIP 341/342 sighash directly |
| One-time vault, so attest *must* rotate to a change vault | SHRINCS signs many times; change can return to the same vault |
| P2WSH relay limits (80 B items, 3,600 B script, 201 ops) | P2MR 0xc2 leaves: stack items up to 6,000 B |
| Multisig co-signers were classical ECDSA | Every key is SHRINCS; the whole policy is post-quantum |
| Signed password lock was post-quantum only via PQSB | Signed password lock uses a SHRINCS key |
| `OP_CHECKMULTISIG` | `OP_CHECKSIGADD` (tapscript rules apply in 0xc2 leaves) |

What stays the same in each type is its meaning: a hashlock, a signed statement bound to a
vault identity, and a holder-plus-k-of-n policy.

## 2. The rules this code relies on

These come from `doc/p2mr-pqc.md` in
[bitcoin-dev](https://github.com/shrincsnet/bitcoin-dev/tree/26-12-08-p2mr-shrincs-p521).

- **Output:** `OP_2 <32-byte Merkle root>`. Leaves and branches use BIP 341's TapLeaf and
  TapBranch tagged hashes. There is no internal key and no key path.
- **Spend:** the witness is `<stack items…> <leaf script> <control block>`.
  - The control block is the leaf version with its low bit set (`0xc3`), followed by the
    sibling hashes up to the root.
- **Every tree here has 2 leaves.** A one-leaf tree, or any leaf version other than
  `0xc2`/`0xc4`, can be spent by *anyone* without running the script.
  - Leaf **A** is the normal spending path.
  - Leaf **B** is a timelocked recovery path:
    `<N> OP_CHECKSEQUENCEVERIFY OP_DROP …`, with N defaulting to 576 blocks, about 1 day at
    150 s per block.
- **SHRINCS key:** 49 bytes, a `0x01` type byte followed by the 48-byte key.
- **SHRINCS signature:**
  - Its size depends on how it was signed:
    - stateful: 548 B at counter 0, growing about 16 B per counter, up to 1,563 B at counter 64;
    - stateless: 5,777 B.
  - It always ends with a hash type byte. The byte is mandatory; this code uses `SIGHASH_ALL`.
  - The signature hash is BIP 342's, with `key_version` set to the key type (`0x01`). It
    commits to every input amount and script and every output.

## 3. Prerequisites

- **The SHRINCSnet binaries**, unpacked in this folder from
  <https://shrincsnet.com/downloads/shrincsnet-bitcoin-52785a9-x86_64-linux-gnu.tar.gz>
  (check it against <https://shrincsnet.com/downloads/SHA256SUMS>). Both the tarball and the
  unpacked folder are gitignored.
  - The default path is `shrincsnet-bitcoin-52785a9-x86_64-linux-gnu/bin`. If that folder is
    missing, the older `d8b7845` bundle is used instead.
  - 52785a9 adds HashCover (leaf 0xc0, `OP_CHECKSHRINCS*`), active on SHRINCSnet from height 1850.
    A d8b7845 node still follows the chain, but it does not accept HashCover spends into its
    mempool. The pqln HashCover channels in section 15 need 52785a9.
- **A running, synced node**, started with the bundled config:

  ```bash
  shrincsnet-bitcoin-52785a9-x86_64-linux-gnu/bin/bitcoind \
      -conf="$PWD/shrincsnet-bitcoin-52785a9-x86_64-linux-gnu/bitcoin.conf" -daemon
  ```

  The node does the checking (`testmempoolaccept`) and the broadcasting (`sendrawtransaction`).
  `--broadcast-via esplora` uses the explorer instead.
- **Python 3.11 or newer.** Only the standard library is needed.
  - The SHRINCS signer is the reference Python code from bitcoin-dev's test framework. It is
    vendored, unmodified, in `shrincstx/vendor/test_framework`, pinned to commit `52785a9`,
    the commit the binaries were built from.
  - To re-vendor it, run `scripts/vendor_test_framework.sh`.
  - Speed: key generation takes about 0.8 s, a stateful signature 0.1 s, a stateless one 4 s.

Optionally, copy `.env.example` to `.env` to change paths. Every setting has a working default.

Run commands with `./stx …`, which is the same as `python3 -m shrincstx …`. Global flags come
before the command:

| Flag | Effect |
|---|---|
| `--json` | Machine-readable output. |
| `--dry-run` | Sign and check with `testmempoolaccept`, then print the hex without broadcasting. |
| `--stateless` | Sign statelessly instead of using a counter. |
| `--broadcast-via node\|esplora` | Choose where to broadcast. |

## 4. Setup

### 4.1 Wallets: every coin lives in a P2MR output

**This tool never holds coins in a classical output.** Here is where coins go:

- **Kept coins** sit in the **P2MR wallet** (`locks/wallet.json`). It is a two-leaf P2MR lock
  whose keys are in the SHRINCS keystore:

  ```
  leaf A:  <wallet key> OP_CHECKSIG                                      everyday spends
  leaf B:  <576> OP_CHECKSEQUENCEVERIFY OP_DROP <backup key> OP_CHECKSIG recovery with a separate key
  ```
- **Faucet claims** pay the P2MR wallet directly.
- **Funding a lock** with `stx fund` spends from the P2MR wallet.
- **Change and leftovers:** every change or leftover output of every command returns to the P2MR
  wallet. That covers wallet payments, lock spends, attest recoveries and multisig payouts.
  Attest change goes back to its own vault, which is also P2MR.
- **Payments to others** (`--to`) can go to any address. Only coins this tool keeps custody of
  must stay in P2MR.

**bitcoind's wallet is a bridge.** It is created with `bitcoin-wallet` as you asked, but its own
outputs are classical (tb1p/tb1q), and it can **pay to** P2MR addresses but cannot sign for them.
So the tool only ever *sweeps* it into P2MR, using `sendall`, which leaves no change output.

```bash
./stx wallet init
```

This does the following:

1. Runs `bitcoin-wallet -signet -signetchallenge=… -wallet=shrincsnet-funder create`.
   The challenge matters: the wallet file records the network magic derived from it, and
   bitcoind refuses a wallet made for the default signet.
2. Loads the wallet in bitcoind and writes its private descriptors to
   **`keys/wallet-keys.txt`** with mode 600.
3. Creates the P2MR wallet. Its keys are `wallet-main` and `wallet-backup` in the keystore; add
   `--hybrid` to make them type 0x07.
4. Sweeps any coins in bitcoind's wallet into the P2MR wallet.

The manual equivalent of steps 1–2:

```bash
B=shrincsnet-bitcoin-52785a9-x86_64-linux-gnu/bin
$B/bitcoin-wallet -signet -signetchallenge=512103e315631984f5d5cbe7e95fe0cf05e9807e90a951c63fa4c01935e59286fb612551ae \
    -wallet=shrincsnet-funder create
$B/bitcoin-cli -signet loadwallet shrincsnet-funder
$B/bitcoin-cli -signet -rpcwallet=shrincsnet-funder listdescriptors true > keys/wallet-keys.txt
```

Wallet commands:

```bash
./stx wallet balance                 # P2MR coins; warns if bitcoind's wallet holds classical coins
./stx wallet address                 # the P2MR wallet's tb1z address
./stx wallet sweep                   # bitcoind wallet -> P2MR wallet (confirmed coins, no change output)
./stx wallet send --to ADDR:SATS [--op-return-text T]   # pay from P2MR; change returns to it
./stx wallet recover --to tb1z...    # leaf B: backup key, after 576 blocks, to another P2MR address
./stx wallet rotate                  # move every coin to a wallet with a fresh key (see 4.4)
./stx wallet sweep-retired           # move coins that reached a retired wallet address into the wallet
./stx wallet new NAME [--hybrid]     # another P2MR wallet with its own keys (see 4.6)
./stx wallet new-address [--label L] # another receive address of the wallet, same keys (see 4.6)
./stx wallet list                    # every P2MR wallet: address, key, signatures left, addresses
./stx wallet dump-keys               # rewrite keys/wallet-keys.txt
./stx -W NAME wallet ...             # any wallet command, on wallet NAME instead of the default
```

**Spending from the P2MR wallet:**

- Coins are chosen largest first, so most payments spend one coin.
- Each input uses one of the wallet key's 65 stateful SHRINCS counters. After those run out, the
  key signs statelessly (5.8 kB per input).
- Bigger payments combine coins: one input per coin, each signed with its own counter, and each
  signature committing to every spent output.

### 4.2 Coins from the faucet

The faucet works in three steps:

1. Request a challenge: `GET https://faucet.shrincsnet.com/api/challenge` returns
   `{"challenge": "...", "bits": 18}`.
2. Find a nonce such that `sha256("<challenge>:<nonce>")` starts with at least `bits` zero
   bits. This takes about a second in Python.
3. Claim: `POST /api/claim` with `{address, sats, challenge, nonce}`.

`./stx faucet` does all three:

```bash
./stx faucet                         # straight into the P2MR wallet, 0.1 sBTC
./stx faucet --sats 100000000        # up to 1 sBTC per claim
./stx faucet --address tb1z...       # or straight into a lock (only tb1z P2MR addresses are accepted)
./stx faucet --info                  # faucet balance and limits
```

A claim is recorded in the P2MR wallet at once, so it can be spent as soon as your node has seen
the transaction. It does not need to confirm first.

Limits: one claim per 15 minutes per IP and per address, and at most 5 sBTC per day per IP.
Coins confirm in the next block, which takes about 150 s.

### 4.3 Secrets and git

`.gitignore` excludes `keys/`, `locks/`, `.env` and the binaries. `keys/` holds:

- `wallet-keys.txt`: bitcoind wallet's descriptors (the bridge);
- `shrincs-keystore.json`: SHRINCS seeds, counters and random lock passwords, including the P2MR
  wallet's keys;
- `cosigner-*.json`: keystores for simulated co-signers.

`locks/` holds the public lock descriptions (including `wallet.json`, the P2MR wallet), signing
requests and signature files.

### 4.4 Rotating the wallet key

The wallet key's 65 stateful signatures run out eventually. After that every input costs a
5.8 kB stateless signature, about 10× the fee. `stx wallet balance` shows `stateful_signatures_left`.
It and every wallet payment warn once 10 or fewer are left.

`stx wallet rotate` starts a new **generation** of the wallet:

1. **Makes the new wallet.** It has a fresh main key, `wallet-main-g2`, then `-g3` and so on.
   - The key kind (SHRINCS or hybrid) stays the same unless you pass `--hybrid` or `--shrincs`.
   - The backup key and recovery delay are kept unless you pass `--new-backup` or `--recovery-blocks N`.
2. **Moves every coin to the new address.** Each transaction spends up to 25 coins into a single
   output, with no change. Each input is signed by the old key, so it uses one of the old key's
   counters, or a stateless signature once they run out.
3. **Switches.** The old wallet file becomes `locks/wallet.gen1.json` (`.gen2`, …), with its
   successor's address recorded. The new wallet becomes `locks/wallet.json`, which every command
   uses from then on.

```bash
./stx --dry-run wallet rotate        # prepares locks/wallet.next.json and checks the moves; switches nothing
./stx wallet rotate                  # finishes with the same prepared keys and address
```

- **Interrupted rotations resume.** The new wallet is prepared as `locks/wallet.next.json` before
  any coin moves. Running `rotate` again reuses it, so a crash or a dry run never produces a second
  set of keys.
- **Retired wallets stay usable.** Their leaf B recovery still works.
- **Payments that reach an old address later** show up as a warning in `wallet balance`.
  `stx wallet sweep-retired` moves them into the current wallet.
- **After rotating,** publish the new address wherever you gave out the old one.

### 4.5 The dashboard

`./stx dash` opens a terminal dashboard (curses) with eight views:

| Key | View | Shows |
|---|---|---|
| `1` | Overview | Balances, broken down below, plus the main wallet, the other wallets and chain status, with any warnings (classical coins, low counters, coins in a retired wallet) |
| `2` | Wallets | Every P2MR wallet: key type, confirmed and unconfirmed balance, coins, stateful signatures left, and its addresses |
| `3` | Locks | Password, multisig and attestation locks: policy, balance, coins, when leaf B recovery opens, and a multisig lock's pending signing request with its co-signature count |
| `4` | P2MR outputs | Every P2MR coin this repo holds: wallets and their addresses, locks, retired wallets, pqln wallets and Lightning channel funding outputs. Each shows its confirmations and whether leaf A or the leaf B recovery is open. The detail pane adds the leaf scripts, keys and counters. |
| `5` | Classical outputs | Coins in bitcoind's bridge wallet (P2TR/P2WPKH, not quantum-safe) |
| `6` | Lightning | Each pqln node's channels: peer, state, capacity, local and remote balance, HTLCs, who funded it, where closes pay |
| `7` | Addresses | Every address: wallets, locks, pqln wallets, channel outputs and bitcoind's addresses, each with its type, whether it is quantum-safe, and what it holds |
| `8` | PSBTs | The PSBTs in `psbts/`: status (unsigned, signed k/n, ready, broadcast), amounts, fee, wallet |

The Overview's balances are split into:

- the P2MR wallets, confirmed and unconfirmed;
- other locks;
- retired wallets;
- pqln wallets;
- your side of open Lightning channels;
- classical coins;

plus the quantum-safe and overall totals.

Navigation: `Tab` or `1`–`8` switch view, `↑`/`↓` (or `j`/`k`) and PgUp/PgDn select a row, the
pane at the bottom shows the selected row's details, `r` refreshes now, and `q` quits. The
dashboard refreshes itself every 60 s (`--interval N`).

**Actions.** Each one opens a form. Then it shows exactly what will happen: the inputs, the outputs
and whose they are, the fee, and the SHRINCS counters it will use. It does nothing until you press
`y`, and `Esc` backs out at any point. `Enter` on a row lists that row's actions, and `m` lists
them all.

| Key | Action |
|---|---|
| `n` | New quantum-safe wallet: a name, SHRINCS or hybrid keys, recovery delay |
| `a` | New receive address for a wallet (same keys; see 4.6) |
| `s` | Send from a wallet: sign with SHRINCS and broadcast now. A destination that is not P2MR is flagged |
| `p` | Create a PSBT from a wallet, to sign later (see 4.7). On the PSBTs view, `Enter` signs it, broadcasts it, shows its base64 or deletes it |
| `i` | Import a PSBT (paste base64 or give a file) |
| `l` | New password-locked output (see 7): password plus the owner's signature, or the password alone (a bounty); 32 random bytes kept in the keystore, or a password you type (shown as dots, stored nowhere); the owner's recovery delay; and, optionally, the amount to fund it with from a P2MR wallet |
| `x` | New multisig output (see 9): k of n co-signers plus a new holder key. Co-signer keys can be made here (in this keystore, for testing) or given as pubkey hex or `.pub.json` files from `stx multisig keygen`. Funded from a P2MR wallet if you choose |
| `f` | Fund the selected lock from a P2MR wallet |
| | On the Locks view, `Enter` spends the selected lock. A password lock spends with the password (leaf A) or goes back to its owner after the delay (leaf B). A multisig lock gets a signing request, is co-signed with any co-signer keys in this keystore, then the holder signs and it is broadcast. If other co-signers must sign, drop their `.sig.json` files in `locks/` and choose *Continue the signing request*. Spends go to a P2MR wallet unless you type an address |
| `o` | Open a Lightning channel funded in one transaction from a P2MR wallet (see 15). The peer is connected first if needed |
| `c` | Close the selected channel, cooperatively or by force. You choose where your share goes: a P2MR wallet, or the node's own P2MR wallet |
| `w` | Move a pqln node's own P2MR wallet coins (sweeps of force-closed channels, for example) into a P2MR wallet |
| | Sweep bitcoind's classical coins into a P2MR wallet (`Enter` on the Classical view, or `m`) |

Actions run in the background, so the views keep refreshing. The dashboard will not quit while one
is still running.

Every refresh runs against the local node only:

- one `scantxoutset` over all of your P2MR addresses;
- `gettxout` for change you recorded that is still unconfirmed;
- `listunspent` on bitcoind's wallet;
- each pqln node's control port. For a stopped node, it reads the channel files instead.

```bash
./stx dash                    # interactive
./stx dash --once             # print every view as text and exit
./stx --json dash --once      # the same snapshot as JSON
```

### 4.6 More wallets, more addresses

**Named wallets.** `stx wallet new savings` makes `locks/savings.json`. It has its own keys,
`savings-main` and `savings-backup`, and the same two leaves as the default wallet. Every wallet
command takes `-W savings`, for example `stx -W savings wallet balance`. The default wallet is
`SHRINCSNET_P2MR_WALLET`, normally `wallet`. Change from a wallet's payments goes back to that
wallet.

**More addresses for one wallet.** `stx wallet new-address` adds address #1, #2 and so on. SHRINCS
keys cannot be tweaked the way secp256k1 keys can, so a new address cannot come from a derived
key. Instead it reuses the wallet's own two leaves and adds a third that is never spent:

```
leaf A:  <wallet key> OP_CHECKSIG                                       (as the wallet's)
leaf B:  <N> OP_CHECKSEQUENCEVERIFY OP_DROP <backup key> OP_CHECKSIG    (as the wallet's)
leaf C:  OP_RETURN <16-byte nonce>     nonce = SHA256(tag || main key seed || i)[:16]
```

The new leaf changes the Merkle root, and so the address.

- **Spends cost the same.** Leaf A still has a 33-byte control block; only leaf B's grows, by 32 B.
- **One counter pool.** Every address signs with the wallet key and shares its 65 stateful
  signatures.
- **Your backup still covers it.** The nonce comes from the key's seed, so the keystore alone
  re-derives every address.
- **Unlinkable until spent.** Nobody without the seed can tell the addresses belong together until
  a spend reveals the shared key.
- **Spending.** Coins at all of a wallet's addresses are spent together, each input with its own
  address's control block.
- **Rotation.** `wallet rotate` moves them too, and the old addresses stay with the retired
  generation.

### 4.7 Quantum-safe PSBTs

`stx psbt` lays out a payment from a P2MR wallet as a BIP 174 PSBT. It can be signed later or
elsewhere, by any keystore holding the key. BIP 174 has no P2MR fields yet, so the leaf travels in
a proprietary field (`0xFC`, identifier `p2mr`). Bitcoin Core's `decodepsbt` and `analyzepsbt`
read these PSBTs and compute their fee.

| Where | Field | Content |
|---|---|---|
| input | `PSBT_IN_WITNESS_UTXO` (0x01) | the coin: amount and P2MR scriptPubKey |
| input | `0xFC p2mr 0x00 <control block>` | leaf script ‖ leaf version (0xc2) |
| input | `PSBT_IN_FINAL_SCRIPTWITNESS` (0x08) | `[signature, leaf script, control block]` once signed |
| output | `0xFC p2mr 0x01` | label (whose output it is) |
| global | `0xFC p2mr 0x02` | JSON: created, wallet, fee rate, note, broadcast txid |

```bash
./stx psbt create --to tb1z...:250000 [--op-return-text T] [--fee-rate R] [--note N]   # psbts/<time>-<txid>.psbt
./stx psbt show FILE                 # inputs (whose, still unspent?), outputs (whose, P2MR?), fee, what is signed
./stx psbt sign FILE [--broadcast]   # sign every input whose key is in this keystore
./stx psbt broadcast FILE            # testmempoolaccept, then broadcast
./stx psbt list
```

- **Creating signs nothing.** It uses no counter. The fee is sized as if 8 other signatures came
  first, because a stateful signature grows 16 B per counter, so the fee rate holds when it is
  signed later.
- **Signing trusts nothing in the PSBT.** It checks that each offered leaf commits to its coin's
  own P2MR address, and that every input is unspent at the stated amount, before it uses a
  counter. Each signature commits to every input amount and every output (BIP 341 sighash), so a
  PSBT cannot misstate the fee.
- **Each signature uses one counter**, even if the PSBT is never broadcast.
- **Several signers.** A PSBT whose inputs belong to different signers is finalized one input at a
  time (`signed 1/2`). Fields from other software are kept unchanged.

## 5. SHRINCS keys and counters (read this)

A SHRINCS key signs **statefully** with a one-time counter. Each key here has an unbalanced
tree of depth 64, giving counters 0–64: **65 small signatures**. After that, or with
`--stateless`, it signs **statelessly** (5,777 B; always safe, but larger and slower).

> Signing two different messages with the same counter leaks the one-time key.

`shrincstx` therefore protects counters as follows:

- **Reserve before signing.** Under an exclusive file lock it writes `next_counter + 1` to
  the keystore and fsyncs it *before* signing. A crash can waste a counter but never reuse one.
- **Dry runs still use counters.** `--dry-run` signs, so it uses one up.
- **Bad input uses none.** A spend that fails a check before signing (wrong password, policy
  refusal, too-small amount) uses no counter.
- **Never restore an old keystore copy onto a machine that signs.** A restored keystore has
  stale counters.
  - The safe way to use a backup is to sign only statelessly from it: `./stx --stateless …`.
- **Inspect keys** with `./stx key list` and `./stx key show ID`.
- **Rotate the wallet before it runs out:** `./stx wallet rotate` (section 4.4).

Each lock's keys are created automatically with names like `NAME-owner`, `NAME-vault` and
`NAME-holder`. You can also create one yourself with `./stx key new ID`.

## 6. Commands common to every lock

```bash
./stx locks                      # list lock files
./stx status NAME                # scripts, unspent coins (via the explorer), spends
./stx fund NAME --sats 200000    # pay to the lock from the P2MR wallet; change stays in P2MR
```

Every spend works the same way:

1. Find the coin: `--outpoint TXID:N`, or by default the largest unspent output at the lock's
   address.
2. Size the fee from the exact signature size of the next counter (`--fee-rate`, default 1 sat/vB).
3. Build the transaction:
   - version 2;
   - `nSequence` is `0xfffffffd` for leaf A, or the CSV value for leaf B;
   - outputs are `--to` payments first, then the remainder (by default to the P2MR wallet), then
     any `OP_RETURN`.
4. Sign: compute the BIP 342 signature hash (`key_version` 0x01, `SIGHASH_ALL`), sign it with
   SHRINCS, and verify the signature locally.
5. Check that the control block hashes up to the lock's Merkle root.
6. Run the node's `testmempoolaccept`. Nothing is broadcast unless the node accepts it.
7. Broadcast, record the spend in the lock file, and print a report.

A report looks like this. It is from an early live run, before leftovers went to the P2MR wallet,
so the output it labels `funder wallet` would now be the P2MR wallet:

```
== pwlock pw-sig: spend with the password (sig)
  spent: 674a1173…2269:0 (200000 sats)
  leaf: A: password + owner signature
  leaf_script: OP_SHA256 7c2d003e… OP_EQUALVERIFY <shrincs:98623a92…> OP_CHECKSIG
  witness_items: 549B, 32B, 86B, 33B
  signatures: pw-sig-owner: 549 B SHRINCS (stateful counter 0)
  outputs: #0 199667 sats -> tb1pkadg… (funder wallet), #1 0 sats -> OP_RETURN
  txid: 9eee11e7a3fcd5b85187af08c1de3a9e479d978389c7ec422fa22ef70f08e45d
  size: 864 B, weight 1329 WU, vsize 333 vB
  fee: 333 sats (1.00 sat/vB)
  node_check: testmempoolaccept: allowed
  broadcast: yes, via node
  links:
    tx: https://mempool.shrincsnet.com/tx/9eee11e7…e45d
    lock_address: https://mempool.shrincsnet.com/address/tb1zl7v3…
```

Open the `tx` link to follow the transaction. The SHRINCSnet explorer decodes P2MR witnesses
and shows which leaf was spent. The REST API is also useful:

```bash
curl https://mempool.shrincsnet.com/api/tx/<txid>/status
```

---

## 7. `pwlock`: password lock

```
leaf A (sig):   OP_SHA256 <sha256(pw)> OP_EQUALVERIFY <owner SHRINCS key> OP_CHECKSIG     witness: [sig, pw]
leaf A (bare):  OP_SHA256 <sha256(pw)> OP_EQUAL                                           witness: [pw]
leaf B:         <N> OP_CHECKSEQUENCEVERIFY OP_DROP <owner SHRINCS key> OP_CHECKSIG         witness: [sig]
```

- **sig:** needs both the password and the owner's post-quantum signature.
- **bare:** needs only the password, as in a public bounty. **It can be front-run:** whoever
  sees the spend in the mempool learns the password and can outbid it to their own address.
  Its outputs, including any `OP_RETURN`, are not signed.
- **Leaf B:** both variants have an owner key, so an unclaimed bounty or a forgotten password
  can be recovered after N blocks.
- **Password:** 1–520 bytes. PQSB's 80 B cap was a P2WSH relay rule. A warning is printed
  below 16 bytes, because anyone can test guesses offline against the address.

```bash
./stx pwlock new mylock --type sig --random              # or --password-file F / --password P
./stx fund mylock --sats 200000
./stx pwlock spend mylock --use-stored --op-return-text "hello"   # or --password-file F
./stx pwlock recover mylock                               # leaf B, after --recovery-blocks confirmations
```

With `--random`, the 32-byte password is stored in the keystore as `pwlock/<name>`, never in
the lock file. `spend` checks `sha256(password)` before anything else, so a typo uses no
counter. After a spend the password is public, because it is in the witness.

## 8. `attest`: post-quantum signed attestations

```
leaf A:  <vault SHRINCS key> OP_CHECKSIG                                         witness: [sig]
leaf B:  <N> OP_CHECKSEQUENCEVERIFY OP_DROP <recovery key> OP_CHECKSIG           witness: [sig]

attestation tx:  input  = the vault coin, spent through leaf A
                 output = payments (--to ADDR:SATS) ...
                          change -> the same vault (default) | --next-vault LOCK | --change-to ADDR
                          OP_RETURN <PQAT envelope>   (always exactly one, always last)
```

The `SIGHASH_ALL` SHRINCS signature commits to every output, including the `OP_RETURN`. So a
valid spend from vault V proves that **whoever controls V's key wrote this payload**. A vault's
address is its identity: publish it out of band.

**PQAT envelope v2** (at most 80 B by default; `--allow-large` raises this to 1,000 B):

| Bytes | Field |
|---|---|
| 0–3 | `PQAT` |
| 4 | version `0x02` |
| 5 | kind |
| 6 | flags: bit 0 is CHAIN (the identity moves to the next vault) |
| 7– | body |

| Kind | Body |
|---|---|
| 1 | text (UTF-8, `--text`) |
| 2 | SHA-256 of a document (`--doc FILE` or `--doc-sha256 HEX`) |
| 3 | next vault, by output index (1 B) |
| 4 | next vault, by 32-byte P2MR program (`--next-vault-program`) |
| 5 | raw bytes (`--raw-hex`) |

Differences from PQSB's v1 envelope:

- Kind 4 carries a P2MR Merkle root instead of a P2WSH script hash.
- Decoding is strict.
- Rotation is optional, because SHRINCS signs many times.

```bash
./stx attest new alice                      # prints the identity address
./stx fund alice --sats 300000
./stx attest attest alice --text "statement #1"            # change returns to alice
./stx attest new alice2
./stx attest attest alice --text "moving on" --next-vault alice2   # CHAIN: change -> alice2
./stx attest attest alice2 --doc paper.pdf                 # continue from the new vault
./stx attest verify <txid> --expect-vault <alice address>  # anyone, no secrets needed
./stx attest encode --text hi                              # preview the envelope bytes
```

`verify` fetches the transaction and the outputs it spends, from the node or the explorer. It
then checks that:

1. the leaf script and control block hash up to the spent output's Merkle root;
2. the vault is the expected one;
3. the SHRINCS signature is valid for the recomputed sighash;
4. the transaction has exactly one envelope, and it is the last output.

Finally it decodes the envelope. Each broadcast attestation is also appended to the public
record `locks/<name>.attest.json`.

### 8.1 `stx post`: type a message, put it on chain

`stx post` is the interactive way to make an OP_RETURN transaction. It asks you three things:

1. **Who posts.** It shows a menu of your attest vaults and their balances, plus two more choices:
   - `n` makes a new attest vault and funds it from the P2MR wallet.
   - `w` posts from the P2MR wallet itself.
2. **The message.** One line of text.
3. **Confirmation.** It shows a preview first, then asks before signing.

```
$ ./stx post
Post as:
  1) hyb-id              199,612 sats  key hyb-id-vault (hybrid)  tb1zvxt7…
  4) id-alice3           299,076 sats  key id-alice3-vault (SHRINCS)  tb1zxfsr…
  n) a new attest vault, funded from the P2MR wallet
  w) the P2MR wallet itself (plain-text OP_RETURN, no PQAT signature identity)
choose [1]:
message: hello from stx post on SHRINCSnet

About to post:
  from       hyb-id (attest vault)  tb1zvxt7…
  message    'hello from stx post on SHRINCSnet' (33 B)
  OP_RETURN  40 B, PQAT v2 text envelope
  spends     455b2847…57e4:0 (199,612 sats, 64 conf)
  signer     hyb-id-vault (hybrid), stateful counter 1, 761 B signature
  fee        383 sats (383 vB at 1 sat/vB); change returns to hyb-id
sign and broadcast? [y/N]: y
== posted: 'hello from stx post on SHRINCSnet'
  txid: 477caf5b…e2b0
  links:
    tx: https://mempool.shrincsnet.com/tx/477caf5b…
```

What gets posted depends on who posts:

| Poster | OP_RETURN contents | Who can prove authorship | Change goes to |
|---|---|---|---|
| attest vault | PQAT v2 text envelope (up to 73 B of text) | anyone, with `stx attest verify TXID --expect-vault ADDR` | the same vault |
| P2MR wallet | the raw UTF-8 text (up to 80 B), which explorers show as plain text | no one: there is no identity claim | the P2MR wallet |

- **Messages over the standard limit.** It asks whether to post a large OP_RETURN, up to about 1,000 B.
  Only Core v30+ nodes relay one.
- **No coins are spent before you confirm.** Answering `n`, or pressing Ctrl-C, signs nothing and
  leaves the signing counter unused.
- **The fee in the preview is the fee you pay.** It is sized for the exact signature of the counter
  shown in the preview.
- **Scripts.** Name the poster with `--vault NAME` or `--wallet`. Pass the message with `-m TEXT`,
  or pipe it in on stdin. Add `--yes` to skip the confirmation prompt.

  ```bash
  echo "build 1234 passed" | ./stx post --vault id-alice3 --yes --json
  ```

## 9. `multisig`: holder + k-of-n co-signers, all post-quantum

```
leaf A:  <holder> OP_CHECKSIGVERIFY <c1> OP_CHECKSIG <c2> OP_CHECKSIGADD ... <cn> OP_CHECKSIGADD <k> OP_NUMEQUAL
         witness (bottom -> top): [sig_cn ... sig_c1, holder_sig]     ("" for co-signers who do not sign)
leaf B:  <N> OP_CHECKSEQUENCEVERIFY OP_DROP <c1> OP_CHECKSIG <c2> OP_CHECKSIGADD ... <k> OP_NUMEQUAL
         witness: [sig_cn ... sig_c1]                                 (co-signers recover without the holder)
```

- **The holder can never spend alone.** A stolen holder keystore is not enough, which is the
  point of PQSB's design.
- **Exactly k co-signer signatures are used.** `OP_NUMEQUAL` needs the count to equal k, so
  extra co-signer signatures are replaced with blanks.
- **All keys are SHRINCS**, and n can be up to 16.
- **Leaf B** lets the co-signers recover the coins after N blocks if the holder's key is lost.

```bash
# each co-signer, on their own machine (simulated here with one keystore file each)
./stx multisig keygen alice --keystore keys/cosigner-alice.json     # -> locks/alice.pub.json
./stx multisig keygen bob   --keystore keys/cosigner-bob.json
./stx multisig keygen carol --keystore keys/cosigner-carol.json

# the holder
./stx multisig new vault --cosigner locks/alice.pub.json --cosigner locks/bob.pub.json \
                         --cosigner locks/carol.pub.json --threshold 2
./stx fund vault --sats 250000
./stx multisig prepare vault --to tb1...:100000 --op-return-text "memo"   # -> locks/vault.request.json

# co-signers check the request independently, then sign
./stx multisig cosign locks/vault.request.json --key alice --keystore keys/cosigner-alice.json \
                      --cosign-info locks/vault.cosign.json --policy policy.json --yes
./stx multisig cosign locks/vault.request.json --key carol --keystore keys/cosigner-carol.json --yes

# the holder adds their signature, checks, broadcasts
./stx multisig finalize vault locks/vault.*.sig.json
./stx multisig verify <txid>
```

**What a co-signer checks.** A co-signer never trusts the request's claims. Before it signs, it:

1. rebuilds the leaf and Merkle path and checks them against the coin's address;
2. confirms its own key is a member and that the leaf B timelock is set correctly;
3. checks the amount and script of the coin it spends with its own node;
4. recomputes the signature hash itself;
5. applies its policy.

The policy is checked **before** signing, so a refusal uses no counter. Possible policy rules
(JSON):

```json
{"allowed_addresses": ["tb1p..."], "max_output_sats": 200000, "max_total_sats": 250000,
 "max_fee": 5000, "max_fee_rate": 10, "allow_op_return": true}
```

**What `finalize` refuses:** stale signatures (for a different txid), signatures from keys
outside the set, invalid signatures, and fewer than k distinct co-signers. The holder signs
last, so a failed finalize uses none of the holder's counters.

**Recovery (leaf B):** run `prepare vault --recovery`, then `cosign` by k co-signers, then
`finalize`. A co-signer can join with `multisig join locks/vault.cosign.json --key ID` to get a
copy of the lock file.

**Fees.** `prepare` sizes the fee before co-signers sign, assuming each co-signer signature
takes the largest stateful size (1,564 B). The real fee rate is therefore usually somewhat
higher than requested.

---

## 10. Hybrid keys: SHRINCS + P-521 + secp256k1 (key type 0x07)

`attest` and `multisig` can also use **hybrid keys**, which are SHRINCSnet's PQC key type `0x07`.
A hybrid signature is valid only if three signatures verify: a post-quantum one (SHRINCS) and two
classical ones (P-521 and secp256k1). The coin therefore stays safe as long as *any one* of the
three schemes holds: SHRINCS against a quantum computer, and the classical schemes against an
unexpected flaw in the new hash-based scheme.

```
key (147 B):        07 || SHRINCS key (48) || P-521 x-only key (66) || secp256k1 x-only key (32)
signature (745 B+): BIP340(m)[64] || P521Schnorr(m || secp_sig)[132] || SHRINCS(m || secp_sig || p521_sig) || 0x01
                    m = BIP 342 signature hash with key_version = 0x07
```

**Signature order.** The signatures go weakest first, and each part signs the signature hash
followed by every part before it. Nobody can swap out a weaker signature without the stronger
keys.

**Counters.** The SHRINCS part uses the key's one-time counters exactly like a plain SHRINCS key.

**Sizes.** A hybrid signature is 196 B larger than a plain SHRINCS one: 745 B at counter 0, and
5,974 B when stateless. That still fits the 6,000 B stack-item limit.

**Tripwire.** Leaf 0xc2 is not affected by the Tripwire, so hybrid keys keep working even if
P-521 is declared broken.

**Commands:**

```bash
./stx attest new myid --hybrid                                   # vault and recovery keys are hybrid
./stx multisig keygen dave --hybrid --keystore keys/cosigner-dave.json
./stx multisig new vault --cosigner locks/dave.pub.json --cosigner locks/bob.pub.json ... \
                         --threshold 2 --holder-hybrid           # SHRINCS and hybrid keys can be mixed
```

Everything else works unchanged:

- `verify` checks hybrid signatures;
- `cosign` and `finalize` compute each key's signature hash with that key's own type byte;
- fees account for the larger signatures.

**Checked against bitcoin-dev.** `tests/test_hybrid.py` checks the signature hash and the hybrid
verifier against bitcoin-dev's consensus test vectors for 0x07 keys
(`tests/data/p2mr_hybrid_secp256k1_vectors.json`).

---

## 11. Transactions broadcast during development

All of these were accepted by the SHRINCSnet node and broadcast.

| Type | Leaf | Transaction |
|---|---|---|
| core smoke test (`<key> CHECKSIG`) | A | [18df1563…a8a8](https://mempool.shrincsnet.com/tx/18df1563ecc6bf32bbe99552f9f07273434ed2696b6d8d5bacad7ca38afba8a8) |
| pwlock sig (+ OP_RETURN) | A | [9eee11e7…e45d](https://mempool.shrincsnet.com/tx/9eee11e7a3fcd5b85187af08c1de3a9e479d978389c7ec422fa22ef70f08e45d) |
| pwlock bare | A | [55a1769b…e291](https://mempool.shrincsnet.com/tx/55a1769babaa9f3b78bb50f8432de9d8c5625cb08f9c8176535915236920e291) |
| attest #1 (change back to vault) | A | [d31282b4…3f30](https://mempool.shrincsnet.com/tx/d31282b4ac35449e1ab192651b333e4c8f0d8d0711e8741d45ec568753e13f30) |
| attest #2 (CHAIN to next vault, counter 1) | A | [6db05d98…b32d](https://mempool.shrincsnet.com/tx/6db05d983ad4fda1e791272b5fa2c2c63e1dc0d7120f35a669eee8f3a164b32d) |
| multisig 2-of-3 (alice + carol + holder) | A | [841b89ce…3322](https://mempool.shrincsnet.com/tx/841b89ce532b5341562fbc6b8ad4343fe25f60e448a9e0e8997601121b333322) |
| pwlock owner recovery (CSV 2 blocks) | B | [e970ff4b…9f71](https://mempool.shrincsnet.com/tx/e970ff4b95ecb647fd910ef5353df1a96baf43b8e94fa1651d7767704c569f71) |
| attest #3 (kind 4: next vault by P2MR program) | A | [46c555db…9510](https://mempool.shrincsnet.com/tx/46c555db9ce333bb00e63c54766e955c4a7df49d1018502b79a2d3a95c7e9510) |
| multisig recovery (bob + carol, no holder, CSV 2 blocks) | B | [af4477ec…4e42](https://mempool.shrincsnet.com/tx/af4477ec4075ae0e2523fc489e33cd2c7bf51d31c89991d255adce9cff904e42) |
| attest with a hybrid vault key (745 B secp256k1 + P-521 + SHRINCS signature) | A | [455b2847…57e4](https://mempool.shrincsnet.com/tx/455b28470f0955b2e7eefff757eb2d18a5a258ca47ba3629a1be33be9bdf57e4) |
| multisig, hybrid holder + hybrid dave + SHRINCS bob (mixed key types) | A | [e2ec0512…35d7](https://mempool.shrincsnet.com/tx/e2ec0512cbeb8fbdd20af6fd7a51db9dc201a9b4db150e7d5f380af2b43335d7) |
| sweep of bitcoind's classical coins into the P2MR wallet (`wallet init`) | – | [8f264634…23cb](https://mempool.shrincsnet.com/tx/8f264634b0b5a8b79f9701caed5e4bb2e141082741517079009b34d5f1e023cb) |
| faucet claim paid straight into the P2MR wallet | – | [d8fca5c3…4661](https://mempool.shrincsnet.com/tx/d8fca5c37c3a274e897c02330ccbb36845ef3b4d6261e81fa699dc5d71374661) |
| `stx fund` from the P2MR wallet, change back to it | A (wallet) | [c06d5497…39ad](https://mempool.shrincsnet.com/tx/c06d54971941bddc3246ea67e33a12f437d4a652d22f06b2783d0e3343a739ad) |
| pwlock spend: payment to tb1p, change to the P2MR wallet | A | [6b3f5785…ba95](https://mempool.shrincsnet.com/tx/6b3f57855d23985d66baf2812cdecaa8dd04cff268360b943403d27aad68ba95) |
| `stx fund` combining two P2MR wallet coins (counters 1 and 2) | A (wallet) | [9b705bb9…d97c](https://mempool.shrincsnet.com/tx/9b705bb95d4c525570c061a044a537aa9c0aac892bb1b670f951f8c8edbbd97c) |
| pwlock spend, everything back to the P2MR wallet | A | [dd1bf941…2143](https://mempool.shrincsnet.com/tx/dd1bf941256601ada95b355acc1d177dbdb67dbe62bf0f9eefebcdaa86de2143) |
| `wallet sweep` of stray classical coins (a payment to a bitcoind address) into P2MR | – | [69ea9f31…2d55](https://mempool.shrincsnet.com/tx/69ea9f31685836617e29c37aa7f99205f1b117937aaea026401cc0e4bd5f2d55) |
| `stx post` (interactive): message from the hybrid vault hyb-id, PQAT text | A | [477caf5b…e2b0](https://mempool.shrincsnet.com/tx/477caf5b1b7ebe83317e968843eec41945ecb2852dba43556e62093de94ae2b0) |
| `stx post --wallet` (piped stdin): plain-text message from the P2MR wallet | A (wallet) | [e12ce16f…f1cf](https://mempool.shrincsnet.com/tx/e12ce16fd47adf013966d3ab6049420741a28000a5bbe4ac3907132f38edf1cf) |
| `./pqln open`: Lightning channel (HashCover, 500,000 sats) funded in one tx from the P2MR wallet | A (wallet) | [893e2aa4…63a3](https://mempool.shrincsnet.com/tx/893e2aa4e8a0a119494366912bd64c77dace564841e7e09078ec7816f1cf63a3) |

`stx attest verify` passed on attestations #1, #2 and #3 and on the `stx post` vault message, and `stx multisig verify` passed on both multisig
spends. Both commands exit with status 1 on a wrong `--expect-vault` or a non-matching transaction.
To repeat all of this in one run, use `python3 tests/live_signet.py --broadcast` (see section 12).

## 12. Tests

```bash
python3 -m unittest discover tests        # 141 tests, offline, ~5 min
```

The tests use a fake node and explorer (`tests/fakes.py`), so they run with no node and no
network. They cover:

- **Keystore:** counter reservation, including a simulated crash, and the stateless fallback.
- **Signature sizes:** the size formula against the reference signer.
- **Trees and signatures:** trees, control blocks and sighash binding.
- **Each lock type's spend paths:** every signature and Merkle path is checked.
- **The envelope:** round-trips and the rejection of malformed envelopes.
- **Attest verify:** rejection of tampered transactions.
- **Multisig witness order:** a small stack interpreter for
  CHECKSIG/CHECKSIGVERIFY/CHECKSIGADD/NUMEQUAL/CSV proves the order is right.
- **Multisig refusals:** stale, foreign and too-few signatures, and policy.
- **Wallet rotation:** every coin moved, batching, dry-run resume, an interrupted switch, retired-wallet sweeps and the low-counter warning.
- **Dashboard:** balances, coin and recovery status, unconfirmed change, warnings, and channels of stopped pqln nodes.
- **`stx post`:** the menu, re-prompts, declining (signs nothing), large messages, new vaults and piped input.
- **Named wallets and addresses:** creating and selecting wallets, addresses re-derived from the
  keystore, payments spending coins at several addresses (every input's control block and
  signature checked), and rotation moving coins at extra addresses.
- **PSBTs:** round trips through base64, creating uses no counter, signing, broadcasting and
  recording change, refusing a leaf that does not commit to the coin or a spent coin before any
  counter is used, partial signing, and keeping other software's fields.
- **Dashboard actions:** each flow driven by scripted answers. Re-prompts, cancelling, declining
  (nothing signed, no counter used), the non-P2MR warning, PSBT create, sign and broadcast, and
  channel close destinations. Open, close and withdraw are run against a fake pqln control port.
  Password and multisig locks are created, funded and spent from the forms. The tests cover:
  passwords that differ, keeping spaces, refusing a wallet that cannot pay before any key is made,
  a wrong password, an early leaf B recovery, all-local multisig co-signing, and a request that
  waits for an outside co-signer's signature file.

- **The installed app:**
  - the encrypted keystore: secrets sealed and bound to their key, a swap detected, lock/unlock
    and the password hook, password change, the idle timeout, plaintext converted with its counters
    kept, and app mode refusing plaintext;
  - the BIP39 vectors and key derivation;
  - restore from words: coins found by `scantxoutset`, old generations stateless, a fresh
    generation, then swept;
  - the setup wizard: create, wrong words, password rules, quitting, restore from words, restore
    from a backup file;
  - the PSBT builder with payment, new-address, password-lock and multisig outputs, and every
    recovery-leaf variant spending through leaf B with the right key.
- **py-pqln** (in its own repository): `PQLN_NO_TXINDEX=1 ./pqln run tests/e2e_regtest.py --pq-wallet`
  runs the full channel test on a node without txindex.

The fakes cannot test consensus itself. That is covered by the live transactions in section 11,
each accepted by the real node's `testmempoolaccept` first.

`tests/live_signet.py` repeats every live step end to end through the CLI, with a unique name prefix.
It also writes a summary of txids to `locks/<prefix>.live-summary.json`.

```bash
python3 tests/live_signet.py                         # preflight and plan only, sends nothing
python3 tests/live_signet.py --broadcast [--faucet]  # the real run (~10 min with the leaf-B steps)
python3 tests/live_signet.py --broadcast --skip-recovery
```

## 13. Troubleshooting

| Message | Meaning and fix |
|---|---|
| `node rejects the transaction: non-BIP68-final` | A leaf B spend made too early. Wait until the coin has `recovery_blocks` confirmations; `stx status NAME` shows it. |
| `no unspent output at tb1z…` | Fund the lock (`stx fund`), or wait for the funding transaction to reach your node. |
| Faucet `HTTP 429` / cooldown | One claim per 15 min per IP and per address. |
| `Wallet file verification failed … not in recognized format` | The wallet was made by `bitcoin-wallet` without `-signetchallenge`. Use `stx wallet init`. |
| Explorer timeouts | The UTXO lookup falls back to the lock's recorded fundings and the node, and broadcasting uses the node by default. |
| `remainder … below dust` | The coin is too small for the outputs and fee. |
| `no P2MR wallet yet` | Run `stx wallet init`. Coins are only ever kept in the P2MR wallet. |
| `… must be a P2MR (tb1z…) address` | Change, faucet claims and recovery must stay in quantum-safe outputs. Payments to others (`--to`) can go anywhere. |
| `bitcoind's wallet holds coins in classical outputs` | Something paid a bitcoind-wallet address. Run `stx wallet sweep` once the coins confirm. |

## 14. Layout

```
stx                         wrapper for python3 -m shrincstx
shrincstx/
  cli.py                    argparse entry point; lock types register themselves
  config.py                 settings from env / .env
  keystore.py               SHRINCS keys and durable one-time counters
  p2mr.py                   trees, tb1z addresses, control blocks, sighash, local checks, disassembler
  node.py / esplora.py      bitcoin-cli wrapper / explorer REST client
  faucet.py                 faucet proof of work and claim
  pqwallet.py               P2MR wallets: named wallets, extra addresses, coins, multi-input payments,
                            funding, sweep, recovery, rotation
  psbt.py                   `stx psbt`: BIP 174 PSBTs for P2MR spends (proprietary p2mr leaf field)
  wallet.py                 wallet setup (bitcoin-wallet bridge wallet + P2MR wallet)
  envelope.py               PQAT v2
  post.py                   `stx post`: interactive OP_RETURN messages
  dashboard.py              `stx dash`: curses dashboard of wallets, outputs, balances, Lightning, PSBTs
  actions.py                the dashboard's actions (forms, confirmations), independent of curses
  report.py                 human and JSON output
  locks/common.py           lock files, coin lookup, outputs, fees, sign-check-broadcast
  locks/pwlock.py, attest.py, multisig.py
  vendor/test_framework/    bitcoin-dev test framework subset (MIT), pinned at 52785a9
  pqln.py                   ./pqln: runs py-pqln against this node and framework; open/close/withdraw
  app.py                    shrincs-wallet: the installed app's entry point (wizard, unlock, node, UI)
  wizard.py                 first-run setup: create, restore from words, restore from a backup file
  seed.py / restore.py      24-word phrase, key derivation, restore by scantxoutset
  backup.py                 encrypted export/import of locks, keys, PSBTs and channel state
  managed_node.py / chain.py  the app's pruned bitcoind; coin discovery from the node alone
  data/bip39_english.txt    BIP39 wordlist (sha256 2f5eed53…dbda)
scripts/vendor_test_framework.sh
scripts/build_release.sh    installable releases (scripts/release.env pins bitcoind and the build tools)
packaging/                  PyInstaller spec, Dockerfile, install.sh, uninstall.sh, README.txt
docs/USER_GUIDE.md          for people who install the app
external/py-pqln/           git submodule: ZeusLN/py-pqln, post-quantum Lightning prototype
pqln                        wrapper for python3 -m shrincstx.pqln
tests/
```

## 15. Lightning: py-pqln

[ZeusLN/py-pqln](https://github.com/ZeusLN/py-pqln) is a prototype post-quantum Lightning channel:
Poon-Dryja channels whose outputs are P2MR, signed with SHRINCS. It supports two families of proposals:

- Dual-Leaf (leaf 0xc2/0xc4);
- HashCover (leaf 0xc0, `OP_CHECKSHRINCS`), including secp256k1 and MuSig2 hybrids.

It also supports zero-fee TRUC commitments and splicing. It is included as a git submodule in
`external/py-pqln`. The submodule points at the fork
[watersnake1/py-pqln](https://github.com/watersnake1/py-pqln). That fork is upstream `9547430` plus
single-transaction channel funding (`openext`/`fundext`, below), plus two control methods:
`setcloseto`, which chooses where a close pays, and `withdraw`, which pays out of the node's own
P2MR wallet.

```bash
git submodule update --init          # after cloning this repo
./pqln --help
```

**How it is wired to this repo.** pqln expects a bitcoin-dev checkout in `$PQLN_BITCOIN_DEV`. It
imports the test framework from `test/functional`, and its regtest tests start `build/bin/bitcoind`.
`./pqln` creates that layout in `.pqln/bitcoin-dev` (gitignored) from two symlinks:

- `test/functional/test_framework` points to `shrincstx/vendor/test_framework`. That copy is
  vendored at 52785a9 and now includes `script_util.py`, so `stx` and pqln sign with the same code.
- `build/bin` points to the node bundle's `bin/`, the folder `SHRINCSNET_BIN` names.

**Defaults for SHRINCSnet.** `./pqln node NAME` starts `python3 -m pqln.node` with:

| Option | Value |
|---|---|
| `--datadir` | `ln/NAME` (gitignored: it holds the node seed and SHRINCS counter state) |
| `--network` / `--bitcoin-datadir` / `--rpcport` | `signet`, `~/.bitcoin` (or `SHRINCSNET_DATADIR`), 38332 |
| `--wallet` | `shrincsnet-funder`, the bitcoind wallet. pqln needs a loaded wallet for its RPC URL. |
| `--peer-port` / `--control-port` | 39735/39736 for the first node, then 39745/39746, …; saved in `ln/NAME/pqln-ports.json` |
| `--pq-wallet` | on: channels are funded from the node's P2MR address, and closes and sweeps pay back to it. Pass `--classical-wallet` to use bitcoind's wallet instead. |

Any `pqln.node` option you pass overrides these defaults. For example, `--proposal hashcover`,
`--truc` or `--feerate 3`. The default proposal is `dual-leaf`.

**Running nodes.** `./pqln start NAME [options]` runs a node in the background and saves its
options, so later restarts keep the same proposal. `./pqln stop NAME` stops it, and `./pqln status`
lists every node: whether it is running, its P2MR wallet and balance, and its channels.
`./pqln node NAME` runs a node in the foreground instead.

**A channel funded directly from this repo's P2MR wallet** takes one transaction, `./pqln open`:

```
stx P2MR wallet coin ──one tx──> channel funding output (P2MR 2-of-2, HashCover)
        └─ change → stx wallet        closes / sweeps / splice-outs → stx wallet (close_to)
```

```bash
./pqln start alice --proposal hashcover          # peers on 39735, control on 39736
./pqln start bob   --proposal hashcover          # peers on 39745, control on 39746 (same proposal)
./pqln cli alice connect 127.0.0.1 39745

./pqln open alice <bob node_id> 500000 --dry-run # preview: coin, fee, change; nothing negotiated or signed
./pqln open alice <bob node_id> 500000           # funds the channel from the stx wallet in one tx
./pqln cli alice listchannels                    # NORMAL after 1 confirmation
./pqln cli bob invoice 10000000                  # msat
./pqln cli alice pay <invoice>
./pqln close alice <channel_id prefix>           # alice's balance pays back to the stx wallet
```

**Closing, and getting coins back into P2MR wallets:**

```bash
./pqln close alice <channel> [--to wallet|savings|node|tb1z…]   # cooperative close
./pqln close alice <channel> --force [--to …]                    # broadcast alice's commitment
./pqln withdraw bob [--to wallet|savings|tb1z…] [--sats N]       # bob's own P2MR wallet -> a stx wallet
```

- **`--to` (`setcloseto`)** redirects this node's share of the close, and of any sweeps after a
  force close, to any P2MR destination. It works on a channel the node did not fund, so bob's share
  can go to a stx wallet too. Without `--to`, a close pays wherever the channel already pays.
- **`withdraw`** moves what a node holds in its own P2MR wallet into a stx P2MR wallet: closes and
  sweeps that paid the node, or coins from `./pqln fund`. It takes all of it, or `--sats N` with the
  change kept.
- **Peers after a restart.** Nodes do not reconnect to their peers by themselves after a restart.
  `./pqln open`, `./pqln close` and the dashboard reconnect a local peer when they need it.
- **The same actions are in `./stx dash`:** `o` opens a channel, `c` closes one, `w` withdraws
  (see 4.5).

`./pqln open` works in four steps. The funding transaction is only signed after both commitments
exist, so the coins can never be stranded in a channel that cannot be closed:

1. **Preview.** It plans the payment against a stand-in P2MR output of the same size. This checks
   the coins and the fee, and signs nothing.
2. **`openext`.** The nodes negotiate the channel, and alice returns its funding address.
   `close_to` is set to the stx wallet's P2MR output, so this channel's cooperative close, sweeps
   and splice-outs pay back to the stx wallet.
3. **`fundext`.** It plans the real payment to that address. Alice receives the unsigned
   transaction and checks it pays the exact amount from witness inputs only, so its txid cannot
   change. The nodes then exchange commitment signatures for that txid.
4. **Sign and broadcast.** The stx wallet signs the transaction with its SHRINCS key (one counter),
   checks it with `testmempoolaccept` and broadcasts it.

`--close-to node` leaves closes paying alice's own pqln wallet, and `--close-to tb1z…` pays
another P2MR address. If anything fails before step 4, nothing is signed: the channel is
abandoned, and the coin stays in the stx wallet.

**Funding through the node's wallet instead** takes two transactions. `./pqln fund alice SATS`
pays alice's P2MR address from the stx wallet. Once that coin has confirmed,
`./pqln cli alice open <bob node_id> SATS` opens a channel from it. Closes of such a channel pay
alice's pqln wallet, and `./pqln withdraw alice` moves them on to the stx wallet.

**py-pqln's own tests** run on a private regtest chain with the bundle's `bitcoind`:

```bash
./pqln run tests/e2e_hashcover_regtest.py --pq-wallet
./pqln run tests/e2e_regtest.py
./pqln run tests/e2e_external_funding_regtest.py  # the fork's additions: openext / fundext / close_to,
                                                  # setcloseto across a restart, withdraw
./pqln run tools/compare_proposals.py
```

**Before relying on it:**

- pqln keeps its own SHRINCS keys and counters in `ln/NAME`. Treat that folder like `keys/`:
  never copy it back over a newer one.
- Its README lists what it does not implement: channel re-establishment, gossip, BOLT 11, and an
  encrypted transport. Use test coins only.
- The `./pqln open … PEER` argument takes a node_id or a local node's name, and `--from WALLET`
  funds from a named wallet.
- **To take upstream changes,** merge ZeusLN's `master` into the fork, push the fork, and then
  commit the new submodule pointer here:

  ```bash
  git -C external/py-pqln pull https://github.com/ZeusLN/py-pqln master
  git -C external/py-pqln push
  git add external/py-pqln
  ```

  If a newer pqln needs a newer node, re-vendor the framework at that node's commit with
  `scripts/vendor_test_framework.sh <commit>`.

## 16. References

- SHRINCSnet documentation: <https://shrincsnet.com/llms-full.txt>
- P2MR / PQC specification: <https://github.com/shrincsnet/bitcoin-dev/blob/26-12-08-p2mr-shrincs-p521/doc/p2mr-pqc.md>
- SHRINCS: <https://delvingbitcoin.org/t/shrincs-324-byte-stateful-post-quantum-signatures-with-static-backups/2158>
- Cryptography upgrade design: <https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338>
- PQSB: <https://github.com/watersnake1/PQSB> (`pytools/`)
