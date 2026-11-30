"""Legacy entry point; the implementation and main entry now live in DACF.py.

New callers should use from DACF import DACF and python DACF.py.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import DACF as _implementation
from DACF import *
from DACF import DACF as MAABE  # Compatibility alias for existing imports.


def __getattr__(name):
    return getattr(_implementation, name)


if __name__ == '__main__':
    _implementation.debug = True
    _implementation.main()
