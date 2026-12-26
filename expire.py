"""Local timer only. No caller can sweep other callers' routes over SSH."""
import sys

sys.path.insert(0, '/usr/local/lib/ce-edge')
from gateway import LOCK, locked
from rpc import gateway

if __name__ == '__main__':
    with locked(LOCK):
        edge = gateway()
        if edge.pending.exists():
            edge.rollback()
        edge.expire()
