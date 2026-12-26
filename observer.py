"""Forced command on an independent probe host. No redirects, proxies or caller-provided URLs."""
import http.client
import ipaddress
import os
import socket
import ssl
import time

if __name__ == "__main__":
    import sys
    sys.path.insert(0, "/usr/local/lib/ce-edge")

from gateway import CONFIG, health_path, hostname, lookup, read, read_json, require

TAILNET = (ipaddress.ip_network('100.64.0.0/10'), ipaddress.ip_network('fd7a:115c:a1e0::/48'))


def probe(query, allowed, context=None):
    name = hostname(query['hostname'])
    policy = lookup(allowed, name)
    require(isinstance(policy, dict))
    confirm = query.get('confirm', False)
    private = query['private']
    expected = query['expected']
    require(type(confirm) is bool and type(private) is bool and policy['private'] is private
            and (expected is None or isinstance(expected, str)))
    if confirm:
        path = '/.well-known/gateway-configuration'
    else:
        path = health_path(query.get('health_path'))
        if name in allowed:
            require(path == policy.get('health_path'))
    ctx = context or ssl.create_default_context()
    with socket.create_connection((name, 443), timeout=5) as sock:
        addr = ipaddress.ip_address(sock.getpeername()[0])
        addresses = policy.get('addresses')
        require(any(addr in network for network in TAILNET) == private
                and isinstance(addresses, list) and str(addr) in addresses, 'unexpected listener')
        try:
            tls = ctx.wrap_socket(sock, server_hostname=name)
        except ssl.SSLError as exc:
            # Network errors, expiry and trust failures never prove deletion.
            require(expected is None and exc.reason == 'TLSV1_UNRECOGNIZED_NAME')
            return
        with tls:
            require(expected is not None)
            if private and confirm:
                # The private name has exactly one fixed socket. Its live SNI binding suffices.
                return
            tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {name}\r\nConnection: close\r\n\r\n'.encode())
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                require(response.status == 204 if confirm else 200 <= response.status < 300)
                if not private:
                    require(response.getheader('X-Gateway-Route') == expected)


def verify(query, allowed, context=None):
    # A successful reload can return before the previous workers have drained.
    for attempt in range(4):
        try:
            probe(query, allowed, context)
            return
        except (OSError, ValueError, http.client.HTTPException):
            if attempt == 3:
                raise
            time.sleep(0.25)


if __name__ == '__main__':
    require(not os.environ.get('SSH_ORIGINAL_COMMAND'))
    raw = sys.stdin.buffer.read(2049)
    require(len(raw) <= 2048)
    verify(read_json(raw), read_json(read(CONFIG / 'observer.json')))
    print('ok')
