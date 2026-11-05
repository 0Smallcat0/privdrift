import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
EVIDENCE = ROOT / "evidence"
OPEN_BOOT = EVIDENCE / "2026-11-05-open-boot" / "policy.txt"
VSIG = EVIDENCE / "2026-11-05-vsig"


def find_secpolcompile():
    """Host secpolcompile from the QNX SDP, if installed."""
    cands = []
    if os.environ.get("QNX_HOST"):
        cands.append(Path(os.environ["QNX_HOST"]) / "usr" / "bin")
    cands += [Path("D:/qnx/qnx800/host/win64/x86_64/usr/bin"),
              Path.home() / "qnx800" / "host" / "linux" / "x86_64" / "usr" / "bin"]
    for d in cands:
        for name in ("secpolcompile.exe", "secpolcompile"):
            if (d / name).exists():
                return str(d / name)
    return shutil.which("secpolcompile")


@pytest.fixture
def secpolcompile():
    exe = find_secpolcompile()
    if not exe:
        pytest.skip("QNX SDP secpolcompile not found (set QNX_HOST)")
    return exe
