"""Make ``src/`` importable when pytest is pointed at ``src/db/arvo`` directly.

The scripts in ``tools/`` are run as ``cd src && uv run -m db.arvo.tools.make_pairs``,
so they import ``oss_fuzz.analysis`` and ``db.arvo.tools.*`` relative to ``src/``.
"""
import sys
from pathlib import Path

_SRC = str(Path(__file__).resolve().parents[2])
if _SRC not in sys.path:
    sys.path.insert(0, _SRC)
