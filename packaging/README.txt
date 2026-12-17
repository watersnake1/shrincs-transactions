shrincs-wallet: a post-quantum wallet for SHRINCSnet (a Bitcoin signet). TEST COINS ONLY.

Install (no root):   ./install.sh        then run: shrincs-wallet
Remove:              ./uninstall.sh      (add --purge to delete your wallet files too)

On first run a setup wizard creates a wallet (24-word recovery phrase + password) or restores one.
The app runs its own pruned SHRINCSnet node (about 1 GB, ports 38532/38533 on 127.0.0.1) and,
if you enable it, a Lightning node. Your files: ~/.local/share/shrincs-wallet

  shrincs-wallet               the wallet (curses UI)
  shrincs-wallet cli --help    every command line tool
  shrincs-wallet ln status     the Lightning node

The consensus code of SHRINCSnet and this wallet have not been reviewed. Do not use real funds.
Bundled: bitcoind (SHRINCSnet build, MIT), Python, py-pqln (MIT), bitcoin-dev test framework (MIT).
