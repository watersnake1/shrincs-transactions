"""shrincs-wallet: the installed app's single entry point.

  shrincs-wallet                 the wallet UI (first run: the setup wizard)
  shrincs-wallet cli ARGS...     every `stx` command, e.g. `shrincs-wallet cli wallet balance`
  shrincs-wallet ln ARGS...      every `./pqln` command (start/stop/status/open/close/...)
  shrincs-wallet --version

Hidden, for the app's own child processes (a frozen binary has no python3 to run `-m pqln.node`):
  shrincs-wallet _pqln-node ARGS...   run a py-pqln node in the foreground
  shrincs-wallet _pqln-cli ARGS...    py-pqln's control-port client
"""
import os
import sys
import threading
import time

from . import __version__, config

USAGE = __doc__


def _no_core_dumps():
    """Keys are decrypted in memory while the app runs: never write them to a core file."""
    try:
        import resource
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ImportError, ValueError, OSError):
        pass


def _run_pqln(module, argv):
    from . import pqln
    if pqln.PQLN_DIR and pqln.PQLN_DIR not in sys.path:
        sys.path.insert(0, pqln.PQLN_DIR)
    mod = __import__(f"pqln.{module}", fromlist=["main"])
    sys.argv = [f"pqln.{module}", *argv]
    return mod.main()


def _unlock(ks, tries=3):
    import getpass
    from .keystore import BadPassword
    for _ in range(tries):
        try:
            ks.unlock(getpass.getpass("keystore password: "))
            return True
        except BadPassword:
            print("wrong password", file=sys.stderr)
        except (EOFError, KeyboardInterrupt):
            return False
    return False


def _start_lightning(ctx, log):
    """Start the app's Lightning node once the chain node answers (a thread: the UI opens at once)."""
    from . import managed_node, pqln
    try:
        for _ in range(120):
            if managed_node.running(ctx.cfg):
                break
            time.sleep(1)
        pqln.app_start(ctx, proposal=ctx.cfg.setting("SHRINCSNET_LN_PROPOSAL") or None)
    except Exception as e:  # noqa: BLE001  (the wallet works without Lightning)
        log.append(f"Lightning node did not start: {e}")


class _PrintIO:
    def progress(self, text):
        print(f"\r{text[:100]:<100}", end="", file=sys.stderr, flush=True)


def _finish_restore(cfg, ks):
    """A restore from words was left waiting for the node to sync: finish it now (before the UI)."""
    from . import report, wizard
    from .locks.common import Ctx
    print("finishing the restore from your recovery phrase (Ctrl-C to leave it for later)…", file=sys.stderr)
    try:
        res = wizard.finish_restore(cfg, Ctx(cfg, keystore=ks), _PrintIO())
        print(file=sys.stderr)
        report.emit(res, False)
    except KeyboardInterrupt:
        print("\nrestore left for the next start", file=sys.stderr)


def ui(argv=()):
    """The wallet UI: the setup wizard while there is no keystore; then unlock, start the node (and the
    Lightning node), and open the dashboard."""
    from . import cli, managed_node, pqln
    from .keystore import Keystore
    from .locks.common import Ctx
    cfg = config.load()
    if not os.path.exists(cfg.keystore):
        if not cfg.app:
            return cli.main(["dash", *argv])
        from . import wizard
        if not wizard.run(cfg):
            return 0
        cfg = config.load()
    if cfg.app:
        ks = Keystore(cfg.keystore, require_encrypted=True)
        if ks.is_locked and not _unlock(ks):
            return 1
        if cfg.managed_node:
            try:
                print("starting the SHRINCSnet node…", file=sys.stderr)
                managed_node.start(cfg)
            except Exception as e:  # noqa: BLE001
                print(f"warning: {e}", file=sys.stderr)
        if config._flag(cfg.setting("SHRINCSNET_RESTORE_PENDING"), False):
            _finish_restore(cfg, ks)
        problems = []
        lightning = config._flag(cfg.setting("SHRINCSNET_LIGHTNING"), False)
        if lightning:
            threading.Thread(target=_start_lightning, args=(Ctx(cfg, keystore=ks), problems), daemon=True).start()
        try:
            return cli.main(["dash", *argv])
        finally:
            for p in problems:
                print(p, file=sys.stderr)
            # Also a node started from the menu: the setting is read again, not as it was at start.
            if pqln._pid(pqln.APP_NODE) and not config._flag(config.load().setting("SHRINCSNET_LN_KEEP_RUNNING"), False):
                print("stopping the Lightning node…", file=sys.stderr)
                pqln.stop_node(pqln.APP_NODE)
    return cli.main(["dash", *argv])


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    _no_core_dumps()
    if argv[:1] in (["--version"], ["-V"]):
        print(f"{config.APP_NAME} {__version__}")
        return 0
    if argv[:1] in (["-h"], ["--help"], ["help"]):
        print(USAGE)
        return 0
    if argv[:1] == ["cli"]:
        from . import cli
        return cli.main(argv[1:])
    if argv[:1] == ["ln"]:
        from . import pqln
        return pqln.main(argv[1:])
    if argv[:1] == ["_pqln-node"]:
        return _run_pqln("node", argv[1:])
    if argv[:1] == ["_pqln-cli"]:
        return _run_pqln("cli", argv[1:])
    if argv and not argv[0].startswith("-"):
        print(f"unknown command {argv[0]!r}\n{USAGE}", file=sys.stderr)
        return 2
    return ui(argv)


if __name__ == "__main__":
    sys.exit(main())
