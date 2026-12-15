"""Command line interface."""

from __future__ import annotations

import argparse

from mcpfence import __version__


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="mcpfence")
    parser.add_argument("--version", action="version", version=f"mcpfence {__version__}")
    parser.parse_args(argv)
    return 0
