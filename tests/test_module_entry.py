"""``python -m pqc_readiness`` runs the CLI without the pqc-assess launcher."""

import subprocess
import sys


def test_python_m_runs_cli():
    proc = subprocess.run(
        [sys.executable, "-m", "pqc_readiness", "--help"],
        capture_output=True, text=True, timeout=60,
    )
    assert proc.returncode == 0, proc.stderr
    assert "scan" in proc.stdout
