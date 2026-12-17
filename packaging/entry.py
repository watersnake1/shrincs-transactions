"""PyInstaller entry point: the frozen shrincs-wallet executable."""
import sys

from shrincstx.app import main

if __name__ == "__main__":
    sys.exit(main())
