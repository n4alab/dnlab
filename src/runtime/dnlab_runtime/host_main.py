#!/usr/bin/python3 -B
"""Isolated service entry for the installed runtime source, without site hooks."""
from pathlib import Path
import sys

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from dnlab_runtime.cli import main
    main()
