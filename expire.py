"""Local recovery and expiry. No caller can sweep other callers' routes over SSH."""
import contextlib
import re
import sys
from pathlib import Path

# Also usable from a verified package when the installed timer is unavailable.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gateway import LOCK, locked, read
from rpc import gateway

INSTALLED_GATEWAY = Path('/usr/local/lib/ce-edge/gateway.py')


def installed_lock(path=INSTALLED_GATEWAY):
    if Path(__file__).resolve().parent == path.parent:
        return None
    data = read(path)
    if data is None:
        return None
    match = re.search(rb"^LOCK\s*=\s*Path\('(/run/[A-Za-z0-9._/-]+\.lock)'\)\s*$", data, re.M)
    other = Path(match.group(1).decode('ascii')) if match else None
    return other if other and other != LOCK else None


def run():
    other = installed_lock()
    with contextlib.ExitStack() as stack:
        if stack.enter_context(locked(LOCK, skip_busy=True)) is None:
            return
        if other is not None and stack.enter_context(locked(other, skip_busy=True)) is None:
            return
        edge = gateway()
        if edge.pending.exists():
            edge.rollback()
        edge.expire()


if __name__ == '__main__':
    run()
