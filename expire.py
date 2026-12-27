"""Local recovery and expiry. No caller can sweep other callers' routes over SSH."""
import sys
from pathlib import Path

# Also usable from a verified package when the installed timer is unavailable.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from gateway import LOCK, locked
from rpc import gateway

if __name__ == '__main__':
    with locked(LOCK, skip_busy=True) as lock_fd:
        if lock_fd is not None:
            edge = gateway()
            if edge.pending.exists():
                edge.rollback()
            edge.expire()
