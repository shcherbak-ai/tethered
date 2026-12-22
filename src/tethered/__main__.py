"""The command line of tethered: ``python -m tethered check``.

One command, ``check``: the preflight check of ``_check.py``.  It reports and
changes nothing, so its exit status is 0 whatever it finds, also when whoever
read its output has stopped reading (``... | head``); a usage error is
argparse's 2.
"""

from __future__ import annotations

import argparse
import contextlib
import errno
import os
import sys

from tethered import _check

# What a write to a pipe gives once its reader has gone: EPIPE, and on Windows
# EINVAL.
_READER_GONE = (errno.EPIPE, errno.EINVAL)


def _discard_stdout() -> None:
    """Point the descriptor of standard output at the null device."""
    # Python flushes sys.stdout once more when it exits.  With the reader gone
    # that flush fails too, and the process would end with a message and the
    # status 120.  This is what the Python documentation advises for a closed
    # pipe.  A standard output without a descriptor has nothing to flush to.
    with contextlib.suppress(OSError, ValueError):
        null = os.open(os.devnull, os.O_WRONLY)
        try:
            os.dup2(null, sys.stdout.fileno())
        finally:
            os.close(null)


def main(argv: list[str] | None = None) -> int:
    """Run the command line with ``argv`` (``sys.argv[1:]`` when None); return the exit status."""
    parser = argparse.ArgumentParser(
        prog="python -m tethered",
        description="tethered: runtime network egress control for Python.",
    )
    commands = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    commands.add_parser(
        "check",
        help="report what of tethered's compatibility page applies to this environment",
        description=(
            "Report what tethered would refuse in this environment, what it would not see, "
            "and what needs configuration, with a link to the documentation for each "
            "finding. It reports what is installed, not what the application uses. Nothing "
            "is activated, imported from third parties, written or sent. The exit status is "
            "0 whatever is found."
        ),
    )
    parser.parse_args(argv)
    try:
        _check.run(sys.stdout)
        sys.stdout.flush()
    except OSError as exc:
        if exc.errno not in _READER_GONE:
            raise
        _discard_stdout()
    return 0


if __name__ == "__main__":
    sys.exit(main())
