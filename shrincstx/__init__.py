"""shrincstx: PQSB-style transaction types on SHRINCSnet, using native SHRINCS signatures in P2MR."""
import os
import sys

# The vendored bitcoin-dev test framework imports itself as the top-level package
# `test_framework`, so put its parent directory on the path once, here.
_VENDOR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "vendor")
if _VENDOR not in sys.path:
    sys.path.insert(0, _VENDOR)

__version__ = "0.1.0"
