# shrincs-wallet user guide

shrincs-wallet is a wallet for **SHRINCSnet**, a test network for post-quantum Bitcoin. Your coins sit
in P2MR outputs (`tb1z…` addresses), and the wallet signs for them with SHRINCS, a hash-based signature
scheme that quantum computers are not known to break.

> **Test coins only.** SHRINCSnet coins have no value. Neither the network's consensus code nor this
> wallet has been reviewed. Never use this software, or anything like it, with real bitcoin.

## Install

Download the release for your machine: `linux-x86_64` for most PCs, `linux-aarch64` for ARM machines
such as a Raspberry Pi 5. Check its hash against `SHA256SUMS`, then:

```sh
tar xzf shrincs-wallet-*-linux-x86_64.tar.gz
cd shrincs-wallet-*-linux-x86_64
./install.sh                 # copies to ~/.local/opt/shrincs-wallet, links ~/.local/bin/shrincs-wallet
shrincs-wallet
```

On Debian or Ubuntu you can use the `.deb` instead: `sudo apt install ./shrincs-wallet_*_amd64.deb`.

Requirements:

- Linux with glibc 2.38 or newer, for example Ubuntu 24.04 or Debian 13.
- About 1 GB of disk.
- A terminal at least 100 columns wide.

## First run: the setup wizard

1. **Create or restore.** You can create a new wallet, restore one from its 24 words, or restore
   from a backup file.
2. **The 24 words.** A new wallet shows its recovery phrase once. Write the words on paper, in
   order, and keep the paper safe. The wizard then asks for three of the words to make sure you
   wrote them down. Anyone who sees these words can take your wallet's coins.
3. **Password.** It must be 10 characters or more. It encrypts your keys on this computer (scrypt,
   then AES-256-GCM). The app asks for it when it starts. It asks again before signing if the app
   has been idle for 15 minutes.
4. **Wallet options.**
   - **Key kind.** SHRINCS is the default. Hybrid adds P-521 and secp256k1 signatures to every
     SHRINCS signature.
   - **Recovery delay.** Every wallet output has two spending paths, called leaves:
     - leaf A: your wallet key signs;
     - leaf B: a backup key, also derived from your words, can move the coins after the delay.

     Write the delay as blocks (`576`) or as time (`12h`, `4d`, `2w`). A block comes about every
     150 seconds.
   - **Lightning.** Choose whether to run a Lightning node, and which scripts it uses.
5. **Node.** The wallet starts its own SHRINCSnet node. It is pruned, so it uses about 1 GB of
   disk, but it still checks every block. The first sync takes a while, and balances show once it
   has caught up.

## Everyday use

The screen has several views, which the number keys and Tab switch between:

| View | What it shows |
|---|---|
| Overview | Balances, your wallet and the Lightning node |
| Wallets | Your P2MR wallets |
| Locks | Password and multisig outputs |
| P2MR outputs | Every coin |
| Lightning | Channels |
| Addresses | Your addresses |
| PSBTs | Transactions waiting for signatures |

`m` opens the menu with every action. Enter opens the actions for the selected row. Every action
shows exactly what it will do and waits for you to press `y`.

- **Get test coins:** m → *Claim test coins from the faucet* (one claim every 15 minutes).
- **Receive:** `a` makes a new address for a wallet. All of a wallet's addresses use the same keys.
- **Send now:** `s`.
- **Build a transaction to sign later (PSBT):** `p` opens a builder. Add any number of outputs:
  - a payment to an address;
  - a payment to a new address of one of your wallets;
  - a **new password-locked output**;
  - a **new multisig output**.

  Each lock has its own **recovery leaf** (leaf B), which can be spent after its delay by:
  - the owner (password locks) or the holder alone (multisig);
  - k of the n co-signers (multisig);
  - a separate new key in this wallet;
  - an outside key. The coin's recovery then belongs to someone else, and this wallet cannot use it.

  The review screen shows the fee and every script before anything is created. Signing and
  broadcasting happen from the PSBTs view, and broadcasting records each lock's funding.
- **Lock the keys:** `L`. **Unlock:** `u`, or just start an action and type the password when asked.

## Signatures run out: rotate

A SHRINCS key makes **65 small stateful signatures**, each with a one-time counter. After that it
switches to stateless signatures, which are about 5.8 kB each and cost more in fees. The Wallets view
shows how many stateful signatures are left. When they run low, use *rotate*: it moves your coins to
a fresh key, which also derives from your words.

Never copy your keys folder to a second computer and sign from both. Two signatures with the same
counter reveal the key.

## Backups

| What | Brings back | How |
|---|---|---|
| The 24 words | The default wallet's coins | Setup wizard → *Restore from a 24-word recovery phrase* |
| A backup file | Locks, extra wallets, PSBTs, Lightning channel state | m → *Export an encrypted backup*; wizard → *Restore from a backup file* |

Locks and Lightning channels **cannot** be rebuilt from the words: a lock needs its scripts and keys,
and a channel needs its state. Export a backup after you create locks or open channels.

- **After restoring from words**, the coins come back in the wallet's old generations. The keys of
  those generations sign statelessly, because their counters cannot be known. The wizard makes a
  fresh generation for new coins. Run *sweep retired* to move the old coins into it.
- **After restoring a backup**, every key in it signs statelessly, because the backup's counters may
  be out of date. Move your coins to fresh keys soon: rotate the wallet, and spend the locks to it.

Forgot your password? Restore from your words on a new install, then restore your locks from a backup
file. The backup file needs the password you had when you exported it.

## Lightning

The app runs one Lightning node, called `main`, while the wallet is open. Channels are funded in one
transaction from your P2MR wallet, and closes pay back to it. **A node that is offline cannot react
if a peer broadcasts an old channel state.** Keep the app running, or turn on
`SHRINCSNET_LN_KEEP_RUNNING=1` in `~/.local/share/shrincs-wallet/config.env`, while you have
channels open.

## Files and settings

Everything lives in `~/.local/share/shrincs-wallet/`:

| Path | What |
|---|---|
| `keys/keystore.json` | Your keys, encrypted. Public keys and signature counters are readable. |
| `locks/` | Public descriptions of your wallets and locks (scripts and addresses) |
| `psbts/` | PSBT files |
| `ln/` | Lightning node state. The node seed is kept in the keystore, not here. |
| `bitcoin/` | The pruned node. It listens only on 127.0.0.1:38532 (RPC); peer connections are outbound only. |
| `config.env` | Settings, written by the app |

Settings you can change in `config.env`:

| Setting | Effect |
|---|---|
| `SHRINCSNET_LOCK_MINUTES` | Minutes idle before the keys lock again (default 15; 0 means never) |
| `SHRINCSNET_LIGHTNING` | Run the Lightning node (1 or 0) |
| `SHRINCSNET_LN_KEEP_RUNNING` | Leave it running after you quit |
| `SHRINCSNET_USE_EXPLORER=1` | Also ask mempool.shrincsnet.com which coins you have. By default the wallet asks only its own node. |
| `SHRINCSNET_MANAGED_NODE=0` | Use a node you run yourself. Set `SHRINCSNET_DATADIR` / `SHRINCSNET_CONF` to point at it. |

The node keeps running after you quit, so it stays in sync; it holds no keys. To stop it, use
m → *Stop the node*, or `shrincs-wallet cli` with any bitcoin-cli command.

## Command line

`shrincs-wallet cli …` runs every command of the developer tool, for example:

```sh
shrincs-wallet cli wallet balance
shrincs-wallet cli keystore status
shrincs-wallet cli multisig recover NAME
```

To pass the password on a file descriptor instead of typing it, use
`SHRINCSNET_PASSWORD_FD=3 shrincs-wallet cli … 3<passfile`.

## Uninstall

`./install.sh`'s folder holds `uninstall.sh`. It removes the program and leaves your wallet files.
`uninstall.sh --purge` also deletes the wallet files, after asking you to confirm.
