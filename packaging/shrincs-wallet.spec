# PyInstaller spec for shrincs-wallet (one folder: the executable plus _internal/; bitcoind is added beside it
# by scripts/build_release.sh). Run from the repository root: pyinstaller packaging/shrincs-wallet.spec
import os

ROOT = os.path.abspath(".")
pathex = [ROOT, os.path.join(ROOT, "shrincstx", "vendor"), os.path.join(ROOT, "external", "py-pqln")]


def modules_in(base, package):
    """Every module of a package, from its files (no import: pqln imports test_framework from a path that
    only exists at run time, and lock types and pqln.node are imported by name)."""
    out = []
    top = os.path.join(base, package)
    for d, dirs, files in os.walk(top):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        rel = os.path.relpath(d, base).replace(os.sep, ".")
        out += [rel] if "__init__.py" in files else []
        out += [f"{rel}.{f[:-3]}" for f in files if f.endswith(".py") and f != "__init__.py"]
    return out


hidden = (modules_in(ROOT, "shrincstx")
          + modules_in(os.path.join(ROOT, "external", "py-pqln"), "pqln")
          + [m for m in modules_in(os.path.join(ROOT, "shrincstx", "vendor"), "test_framework")
             if m != "test_framework.test_framework"])
hidden = [m for m in hidden if not m.startswith("shrincstx.vendor")]

a = Analysis(
    [os.path.join(ROOT, "packaging", "entry.py")],
    pathex=pathex,
    datas=[(os.path.join(ROOT, "shrincstx", "data", "bip39_english.txt"), "shrincstx/data")],
    hiddenimports=hidden,
    excludes=["tkinter", "test", "unittest.mock"],
    noarchive=False,
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, [], exclude_binaries=True, name="shrincs-wallet", console=True, strip=False, upx=False)
coll = COLLECT(exe, a.binaries, a.datas, strip=False, upx=False, name="shrincs-wallet")
