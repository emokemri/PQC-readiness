"""Allow running the tool as ``python -m pqc_readiness``.

Useful on Windows, where security policy may block the unsigned ``pqc-assess.exe``
launcher that pip generates.
"""

import sys

from pqc_readiness.cli import main

if __name__ == "__main__":
    sys.exit(main())
