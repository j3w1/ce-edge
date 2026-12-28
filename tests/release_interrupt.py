"""Hosted trial only. Trace the real switch, then interrupt each operation in a new process."""
import fcntl
import os
from pathlib import Path
import sys

_, directory, mode, index, *args = sys.argv
step = args.pop(0) if args and args[0] in ('install', 'try', 'switch-on', 'rpc') else 'switch-on'
sys.path.insert(0, str(Path(directory) / 'scripts'))
import release
import gateway

sys.argv = [step + '.py', *args]
events = Path.cwd() / 'steps'
steps = []
expect_old_lock = step != 'rpc' and (release.active_uses_old_lock() or os.path.lexists(release.OLD_LOCK))
verified_before_old = (step == 'try'
                       and (rec := release.receipt(release.VERIFIED)) is not None
                       and 'before' in rec
                       and release.before_uses_old_lock(rec['before']))
recovering = False


def after(label):
    global recovering
    locks = [gateway.LOCK]
    if step == 'rpc':
        assert not release.OLD_LOCK.exists(), 'rpc used old lock at ' + label
    else:
        if expect_old_lock or (recovering and verified_before_old):
            locks.append(release.OLD_LOCK)
        else:
            assert not release.OLD_LOCK.exists(), 'neutral release created old lock at ' + label
        if step in ('switch-on', 'try'):
            locks.append(gateway.load_paths(gateway.read, gateway.CONFIG)['tls_lock'])
    for path in locks:
        with path.open('rb') as lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise AssertionError(f'route lock {path} was dropped at {label}')
    steps.append(label)
    if label.startswith('fsync ') and len(steps) <= 2:
        steps.pop()
        return
    if mode == 'trace':
        events.write_text('\n'.join(steps))
    elif (index == label and steps.count(label) == 1) or str(len(steps)) == index:
        if index.isdecimal():
            assert events.read_text().splitlines()[len(steps)-1] == label
        print('Forced', mode, 'after', index, label, flush=True)
        if mode == 'stop':
            os._exit(77)
        recovering = True
        raise RuntimeError('injected failure')


def wrap(module, attribute, label):
    original = getattr(module, attribute)

    def traced(*args, **kwargs):
        result = original(*args, **kwargs)
        after(label(*args))
        return result

    setattr(module, attribute, traced)


wrap(release, 'atomic', lambda path, data: ('remove ' if data is None else 'write ') + path.name)
wrap(release, 'baseline', lambda: 'baseline')
wrap(release, 'sync', lambda path: 'fsync ' + str(path))
wrap(gateway, 'atomic', lambda path, data: 'gateway write ' + path.name)
wrap(gateway.Gateway, 'request', lambda edge, caller, req: req['op'])
wrap(os, 'replace', lambda src, dst: 'replace ' + Path(dst).name)
# Capture the directory sync inside atomic() as well as explicit sync() calls.
fsync = os.fsync


def sync_receipt(fd):
    fsync(fd)
    if (steps and steps[-1] in ('replace pending.json', 'replace verified.json')
            and Path(f'/proc/self/fd/{fd}').resolve() == release.WORK):
        after('durable ' + steps[-1].split()[1])


os.fsync = sync_receipt
# The installer passes tuples and the gateway passes lists, even after re-import.
import subprocess
command = subprocess.run


def traced(args, **kwargs):
    result = command(args, **kwargs)
    if isinstance(args, (list, tuple)) and args[0] in ('systemctl', 'nginx'):
        after(' '.join(args))
    return result


subprocess.run = traced
if step == 'rpc':
    import rpc
    rpc.main()
else:
    release.main(step)
