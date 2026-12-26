"""Hosted trial only. Trace the real switch, then interrupt each operation in a new process."""
import fcntl
import os
from pathlib import Path
import sys

_, directory, mode, index, *args = sys.argv
sys.path.insert(0, str(Path(directory) / 'scripts'))
import release
import gateway

sys.argv = ['switch-on.py', *args]
events = Path.cwd() / 'steps'
steps = []


def after(label):
    with gateway.LOCK.open('rb') as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise AssertionError('route lock was dropped at ' + label)
    steps.append(label)
    if label.startswith('fsync ') and len(steps) <= 2:
        steps.pop()
        return
    if mode == 'trace':
        events.write_text('\n'.join(steps))
    elif len(steps) == int(index):
        assert events.read_text().splitlines()[len(steps)-1] == label
        print('Forced', mode, 'after', index, label, flush=True)
        if mode == 'stop':
            os._exit(77)
        raise RuntimeError('injected failure')


def wrap(module, attribute, label):
    original = getattr(module, attribute)

    def traced(*args, **kwargs):
        result = original(*args, **kwargs)
        after(label(*args))
        return result

    setattr(module, attribute, traced)


wrap(release, 'atomic', lambda path, data: 'write ' + path.name)
wrap(release, 'baseline', lambda: 'baseline')
wrap(release, 'sync', lambda path: 'fsync ' + str(path))
wrap(gateway, 'atomic', lambda path, data: 'gateway write ' + path.name)
wrap(gateway.Gateway, 'request', lambda edge, caller, req: req['op'])
wrap(os, 'replace', lambda src, dst: 'replace ' + Path(dst).name)
# Include the gateway's nginx test, reload and active check even after re-import.
import subprocess
command = subprocess.run


def traced(args, **kwargs):
    result = command(args, **kwargs)
    if isinstance(args, list) and args[0] in ('systemctl', 'nginx'):
        after(' '.join(args))
    return result


subprocess.run = traced
release.main('switch-on')
