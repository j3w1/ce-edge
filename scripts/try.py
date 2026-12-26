#!/usr/bin/python3 -I
"""Run in switch-on's process so no writer can enter between activation and try."""
from pathlib import Path
import sys


def exercise(name, target, registry, rollback, remember):
    from gateway import API, atomic, lookup, read, require
    import rpc

    edge = rpc.gateway()
    original = edge.load()
    require(name not in original['routes'], 'test name already active')
    grant = lookup(edge.grants, name)
    require(grant and grant['kind'] == 'preview', 'test preview grant required')
    remember(name)

    # Use the live listener and real gateway writer, but a private copy of the
    # registry. Closing a preview must not consume history or change deadlines.
    atomic(registry, read(edge.registry))
    edge.registry = registry
    edge.pending = rollback

    def request(op, **params):
        return edge.request(grant['owner'], dict(api_version=API, op=op, params=dict(hostname=name, **params)))

    request('route.preview.set', target=target, ttl_hours=1)
    require(request('edge.health')['tested'] is True, 'gateway probe failed')
    request('route.preview.close')
    require(edge.load()['routes'] == original['routes'], 'route drift')


if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from release import main
    main('try')
