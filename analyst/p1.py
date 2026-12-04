"""Access to the copied Project 1 scorer (p1_model/p1_scoring), loaded once per process."""
from __future__ import annotations

import sys

from .config import ROOT

sys.path.insert(0, str(ROOT / "p1_model" / "p1_scoring"))
import scorer  # noqa: E402,F401
