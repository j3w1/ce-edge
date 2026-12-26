"""One root-owned loopback listener for the private TLS names."""
from __future__ import annotations

import asyncio
import concurrent.futures
from dataclasses import dataclass
import ipaddress
import logging
import os
import signal
import socket
import ssl
import struct
import time

if __name__ == "__main__":
    import sys
    sys.path.insert(0, "/usr/local/lib/ce-edge")

from gateway import CONFIG, hostname, read, read_json, socket_path
from certificates import check_chain

SIGNATURE = b'\r\n\r\n\0\r\nQUIT\n'
AUTHORITY = 0x02
HEADER_LIMIT, HEADER_TIMEOUT, HANDSHAKE_TIMEOUT = 512, 5, 10
TLS_CLOSE_TIMEOUT = 5
CONNECTION_LIMIT, BLOCK = 1024, 65536
SOURCE_CONNECTION_LIMIT = 32
LOOKUP_CONCURRENCY, LOOKUP_TIMEOUT = 8, 1
LOG_INTERVAL = 3600
TAILNET = (ipaddress.ip_network('100.64.0.0/10'), ipaddress.ip_network('fd7a:115c:a1e0::/48'))
log = logging.getLogger('gateway-door')


class Refused(ValueError):
    """A fixed, nonsecret refusal reason, suitable for rate-limited logging."""


class RateLimit:
    def __init__(self, clock=None, interval=LOG_INTERVAL):
        self.clock, self.interval = clock or time.monotonic, interval
        self.seen = {}

    def warn(self, cause):
        now = self.clock()
        self.seen = {key: until for key, until in self.seen.items() if until > now}
        # Bound memory even if many different uids or PROXY sources are refused in one hour.
        if len(self.seen) >= 256 and cause not in self.seen:
            cause = 'additional refusal causes; log rate limited'
        if cause not in self.seen:
            self.seen[cause] = now + self.interval
            log.warning('tls: %s', cause)


def _address(value):
    ip = ipaddress.ip_address(value)
    return ip.ipv4_mapped if ip.version == 6 and ip.ipv4_mapped else ip


def _diag_request(peer, local):
    """nlmsghdr + inet_diag_req_v2 (linux/inet_diag.h), exact reversed tuple, never NLM_F_DUMP.

    Native-endian headers/counters, network-endian ports/addresses. sockid is 48 bytes: two ports,
    two 16-byte addresses (IPv4 in the first word), interface 0 and two INET_DIAG_NOCOOKIE words.
    """
    source, destination = _address(peer[0]), _address(local[0])
    if source.version != destination.version:
        raise ValueError('different address families')
    family = socket.AF_INET if source.version == 4 else socket.AF_INET6
    body = struct.pack('=BBBBI', family, socket.IPPROTO_TCP, 0, 0, 1 << 1)  # TCP_ESTABLISHED
    body += struct.pack('!HH', peer[1], local[1]) + source.packed.ljust(16, b'\0') + destination.packed.ljust(16, b'\0')
    body += struct.pack('=III', 0, 0xffffffff, 0xffffffff)
    return struct.pack('=IHHII', 16 + len(body), 20, 1, 1, 0) + body  # SOCK_DIAG_BY_FAMILY, NLM_F_REQUEST


def _diag_exchange(request):
    # One private socket/request: no unsolicited subscriptions, dump, shared replies or stale sequence.
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW | socket.SOCK_CLOEXEC, 4) as netlink:  # NETLINK_SOCK_DIAG
        netlink.settimeout(LOOKUP_TIMEOUT)
        netlink.connect((0, 0))
        netlink.sendall(request)
        data, _, flags, sender = netlink.recvmsg(4096)
        if sender[0] != 0 or flags & socket.MSG_TRUNC:
            raise ValueError('invalid sock_diag sender or truncated answer')
        return data


def _diag_reply(data, peer, local):
    # inet_diag_msg is 72 bytes; uid and inode are u32s at offsets 64 and 68. Validate the
    # envelope and returned tuple as well: an error, multipart/dump or second answer is no proof.
    if len(data) < 88:
        raise ValueError('short sock_diag answer')
    size, kind, flags, sequence, _pid = struct.unpack_from('=IHHII', data)
    if size < 88 or ((size + 3) & ~3) != len(data) or kind != 20 or flags & 2 or sequence != 1:
        raise ValueError('unexpected sock_diag answer')
    family, state = data[16:18]
    if family not in (socket.AF_INET, socket.AF_INET6):
        raise ValueError('invalid sock_diag family')
    width = 4 if family == socket.AF_INET else 16
    source_port, destination_port = struct.unpack_from('!HH', data, 20)
    source = _address(socket.inet_ntop(family, data[24:24 + width]))
    destination = _address(socket.inet_ntop(family, data[40:40 + width]))
    uid, inode = struct.unpack_from('=II', data, 80)
    if ((source, source_port), (destination, destination_port)) != \
            ((_address(peer[0]), peer[1]), (_address(local[0]), local[1])):
        raise ValueError('different sock_diag tuple')
    if state != 1 or not inode:
        raise ValueError('peer socket is not live')
    return uid


def peer_uid(peer, local, exchange=None):
    """uid of the live *connecting* socket, from one exact NETLINK_SOCK_DIAG request (O(1)).

    No /proc walk or fallback. Missing, failed, malformed or non-established evidence refuses.
    `exchange(request)` injects the entire kernel view; mocked tests never open a netlink socket.
    This blocking, bounded query runs only in a concurrency-limited worker thread.
    """
    try:
        return _diag_reply((exchange or _diag_exchange)(_diag_request(peer, local)), peer, local)
    except (OSError, ValueError, struct.error, IndexError):
        raise Refused('peer socket proof unavailable or not live; closed unread') from None


@dataclass(frozen=True)
class Proxy:
    family: int
    source: str
    destination: str
    source_port: int
    destination_port: int

    def header(self, authority=None):
        version = 4 if self.family == socket.AF_INET else 6
        body = ipaddress.ip_address(self.source).packed + ipaddress.ip_address(self.destination).packed
        body += struct.pack('!HH', self.source_port, self.destination_port)
        if authority is not None:
            value = authority.lower().encode('ascii')
            body += struct.pack('!BH', AUTHORITY, len(value)) + value
        return SIGNATURE + bytes((0x21, 0x11 if version == 4 else 0x21)) + struct.pack('!H', len(body)) + body


def _header_size(head):
    if len(head) != 16 or head[:12] != SIGNATURE:
        raise Refused('invalid PROXY signature')
    if head[12] != 0x21:
        raise Refused('PROXY v2 PROXY command required')
    if head[13] not in (0x11, 0x21):
        raise Refused('PROXY TCP4 or TCP6 required')
    size = struct.unpack('!H', head[14:16])[0]
    minimum = 12 if head[13] == 0x11 else 36
    if size < minimum or size + 16 > HEADER_LIMIT:
        raise Refused('invalid PROXY length')
    return size


def parse_proxy_header(data):
    size = _header_size(data[:16])
    if len(data) != 16 + size:
        raise Refused('incomplete PROXY header')
    family, width = (socket.AF_INET, 4) if data[13] == 0x11 else (socket.AF_INET6, 16)
    source = ipaddress.ip_address(data[16:16 + width])
    destination = ipaddress.ip_address(data[16 + width:16 + width * 2])
    source_port, destination_port = struct.unpack('!HH', data[16 + width * 2:20 + width * 2])
    if not any(source.version == network.version and source in network for network in TAILNET):
        raise Refused('PROXY source is not a Tailscale address')
    # TLVs convey no authority on this hop. Check their framing, then discard them all.
    offset = 20 + width * 2
    while offset < len(data):
        if len(data) - offset < 3:
            raise Refused('incomplete PROXY TLV')
        length = struct.unpack('!H', data[offset + 1:offset + 3])[0]
        offset += 3 + length
        if offset > len(data):
            raise Refused('incomplete PROXY TLV')
    return Proxy(family, str(source), str(destination), source_port, destination_port)


async def _exact(sock, count):
    out = bytearray()
    while len(out) < count:
        data = await asyncio.get_running_loop().sock_recv(sock, count - len(out))
        if not data:
            raise Refused('incomplete PROXY header')
        out.extend(data)
    return bytes(out)


async def read_proxy_header(sock):
    """Read exactly the header on the raw socket. Bytes after it are TLS, never a StreamReader's lookahead."""
    async with asyncio.timeout(HEADER_TIMEOUT):
        head = await _exact(sock, 16)
        return parse_proxy_header(head + await _exact(sock, _header_size(head)))


def context():
    out = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    out.minimum_version = ssl.TLSVersion.TLSv1_2
    out.set_alpn_protocols(['http/1.1'])
    return out


def routes(directory=CONFIG / 'door.d', certs=CONFIG / 'certs'):
    result = {}
    for path in sorted(directory.iterdir()):
        if path.suffix != '.json':
            continue
        doc = read_json(read(path, 4096))
        if set(doc) != {'name', 'certificate', 'socket'}:
            raise Refused('invalid door')
        name = hostname(doc['name'])
        if name in result or doc['certificate'] != name:
            raise Refused('duplicate name or different certificate')
        endpoint = socket_path(doc['socket'])
        chain, key = (certs / name / leaf for leaf in ('fullchain.pem', 'privkey.pem'))
        try:
            check_chain(chain, name, seconds=0)
            ctx = context()
            ctx.load_cert_chain(chain, key, password=lambda: b'')
        except (OSError, ValueError):
            # A missing or broken chain must not remove other hosts from the listener.
            result[name] = None
            continue
        result[name] = (ctx, endpoint)
    return result


class TLS:
    """TLS over a nonblocking socket. One reader feeds the BIO; a lock orders all encrypted writes.

    A received close_notify half-closes the UI's write end. On UI EOF, drain queued device records
    before sending close_notify: unwrap() otherwise consumes them as an invalid shutdown answer.
    A TLS shutdown error ends input too; TLS does not guarantee two independent TCP half-closes.
    Each pump drains its destination before reading another block; established streams have no idle timer.
    """
    def __init__(self, sock, hosts):
        self.sock, self.host = sock, None
        self.loop = asyncio.get_running_loop()
        self.incoming, self.outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
        router = context()

        def sni(tls, name, initial):
            name = name.lower() if name else None
            if name not in hosts:
                return ssl.ALERT_DESCRIPTION_UNRECOGNIZED_NAME
            if hosts[name] is None:
                return ssl.ALERT_DESCRIPTION_INTERNAL_ERROR
            tls.context, self.host = hosts[name], name
        router.sni_callback = sni
        self.tls = router.wrap_bio(self.incoming, self.outgoing, server_side=True)
        self.send_lock = asyncio.Lock()
        self.changed = self.loop.create_future()
        self.plaintext, self.input_finished = bytearray(), False

    async def flush(self):
        # A blocked write must not hold up plaintext in the other direction when reading generated no
        # TLS output. The active sender already owns the ciphertext it took from the BIO.
        if not self.outgoing.pending:
            return
        async with self.send_lock:
            while self.outgoing.pending:
                await self.loop.sock_sendall(self.sock, self.outgoing.read())

    async def feed(self):
        data = await self.loop.sock_recv(self.sock, BLOCK)
        if data:
            self.incoming.write(data)
        else:
            self.incoming.write_eof()
        changed, self.changed = self.changed, self.loop.create_future()
        if not changed.done():
            changed.set_result(None)

    async def handshake(self):
        while True:
            try:
                self.tls.do_handshake()
            except ssl.SSLWantReadError:
                await self.flush()
                await self.feed()
            except ssl.SSLWantWriteError:
                await self.flush()
            except ssl.SSLError:
                # Send the SNI refusal alert. An EOF does not prove that a name is gone.
                await self.flush()
                raise
            else:
                await self.flush()
                return

    async def read(self):
        while True:
            if self.plaintext:
                data = bytes(self.plaintext)
                self.plaintext.clear()
                return data
            if self.input_finished:
                return b''
            try:
                data = self.tls.read(BLOCK)
            except ssl.SSLWantReadError:
                await self.flush()
                await self.feed()
            except ssl.SSLWantWriteError:
                await self.flush()
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b''
            else:
                await self.flush()
                return data

    async def write(self, data):
        while data:
            changed = self.changed
            try:
                size = self.tls.write(data)
            except ssl.SSLWantReadError:
                await self.flush()
                await changed
            except ssl.SSLWantWriteError:
                await self.flush()
            else:
                data = data[size:]
                await self.flush()

    async def write_eof(self):
        # The other pump can be blocked in the UI's drain(), with complete small TLS records
        # still in the BIO. Save those bytes first (bounded by one feed() plus SSL's pending
        # record), without reading more from the socket or bypassing the UI's backpressure.
        while True:
            try:
                data = self.tls.read(BLOCK)
            except (ssl.SSLWantReadError, ssl.SSLZeroReturnError, ssl.SSLEOFError):
                break
            if not data:
                break
            self.plaintext.extend(data)
        try:
            self.tls.unwrap()
        except (ssl.SSLWantReadError, ssl.SSLZeroReturnError):
            pass
        except ssl.SSLError:
            # In particular APPLICATION_DATA_AFTER_CLOSE_NOTIFY. OpenSSL may already have
            # queued close_notify; send it even when the shutdown cannot keep receiving.
            self.input_finished = True
        await self.flush()
        self.sock.shutdown(socket.SHUT_WR)


async def _to_ui(tls, writer):
    while data := await tls.read():
        writer.write(data)
        await writer.drain()
    writer.write_eof()
    await writer.drain()


async def _from_ui(reader, tls):
    while data := await reader.read(BLOCK):
        await tls.write(data)
    await tls.write_eof()


class Terminator:
    def __init__(self, lookup=None, load=routes, limit=CONNECTION_LIMIT,
                 source_limit=SOURCE_CONNECTION_LIMIT):
        self.warned = RateLimit()
        self.load = load
        self.cache = {}
        self.snapshot = None
        self.retry_at = float('inf')
        self.refresh = asyncio.Lock()
        self.lookup = lookup or peer_uid
        self.limit = limit
        self.source_limit, self.sources = source_limit, {}
        self.lookups = asyncio.Semaphore(LOOKUP_CONCURRENCY)
        # The uid proofs get their own LOOKUP_CONCURRENCY threads. asyncio's default executor is shared, and its size
        # follows the CPU count (six threads on two CPUs), so it would neither hold nor guarantee the bound.
        self.lookup_pool = concurrent.futures.ThreadPoolExecutor(LOOKUP_CONCURRENCY, 'gateway-door-uid')
        self.connections = set()

    async def current(self):
        async with self.refresh:
            try:
                stamp = await asyncio.to_thread(self.stamp)
                if stamp != self.snapshot or time.monotonic() >= self.retry_at:
                    fresh = await asyncio.to_thread(self.load)
                    if stamp != await asyncio.to_thread(self.stamp):
                        raise Refused('configuration changed during reload')
                    self.cache, self.snapshot = fresh, stamp
                    self.retry_at = time.monotonic() + 5 if None in fresh.values() else float('inf')
                return self.cache
            except (OSError, TypeError, ValueError, KeyError, RuntimeError):
                self.snapshot = None
                raise Refused('unusable private configuration') from None

    @staticmethod
    def stamp():
        paths = sorted((CONFIG / 'door.d').glob('*.json'))
        paths.extend(sorted((CONFIG / 'certs').glob('*/*.pem')))
        return tuple((p, s.st_dev, s.st_ino, s.st_mtime_ns, s.st_ctime_ns)
                     for p in paths for s in [p.stat()])

    async def connection(self, sock):
        writer, pumps, source = None, [], None
        try:
            peer, local = sock.getpeername(), sock.getsockname()
            async with self.lookups:
                uid = await asyncio.get_running_loop().run_in_executor(self.lookup_pool, self.lookup, peer, local)
            if uid != 0:
                raise Refused('peer socket uid ' + str(uid) + '; closed unread')
            proxy = await read_proxy_header(sock)
            routes = await self.current()
            if self.sources.get(proxy.source, 0) >= self.source_limit:
                raise Refused('PROXY source ' + proxy.source + ' connection limit reached; closing')
            source = proxy.source
            self.sources[source] = self.sources.get(source, 0) + 1
            tls = TLS(sock, {host: route and route[0] for host, route in routes.items()})
            await asyncio.wait_for(tls.handshake(), HANDSHAKE_TIMEOUT)
            ui_socket = routes[tls.host][1]
            try:
                reader, writer = await asyncio.wait_for(asyncio.open_unix_connection(str(ui_socket)), 5)
            except OSError:
                raise Refused('UI socket unavailable; closing TLS connection') from None
            writer.write(proxy.header(tls.host))
            await writer.drain()
            pumps = [asyncio.create_task(_to_ui(tls, writer)), asyncio.create_task(_from_ui(reader, tls))]
            await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            if pumps[1].done():
                pumps[1].result()
                # The UI has ended this connection (including identity refusals/head timeouts).
                # Keep a short TLS shutdown grace for queued input/the peer's close_notify, but
                # an uncooperative device must not keep its slot forever after the UI closed.
                await asyncio.wait_for(pumps[0], TLS_CLOSE_TIMEOUT)
            else:
                pumps[0].result()
                await pumps[1]  # device EOF may still be followed by the UI's final answer
        except Refused as e:
            self.warned.warn(str(e))
        except TimeoutError:
            self.warned.warn('PROXY header, TLS handshake, UI connect or TLS close timed out')
        except (OSError, ssl.SSLError):
            self.warned.warn('TLS connection ended or handshake refused')
        finally:
            for pump in pumps:
                pump.cancel()
            await asyncio.gather(*pumps, return_exceptions=True)
            if writer is not None:
                writer.close()
                try:
                    await writer.wait_closed()
                except OSError:
                    pass
            sock.close()
            if source is not None:
                self.sources[source] -= 1
                if not self.sources[source]:
                    del self.sources[source]

    async def serve(self, listener):
        listener.setblocking(False)
        try:
            while True:
                sock, _ = await asyncio.get_running_loop().sock_accept(listener)
                sock.setblocking(False)
                if len(self.connections) >= self.limit:
                    self.warned.warn('connection limit reached; closed unread')
                    sock.close()
                    continue
                connection = self.connection(sock)
                task = asyncio.create_task(connection)
                self.connections.add(task)
                task.add_done_callback(self.connections.discard)
        finally:
            for task in self.connections:
                task.cancel()
            await asyncio.gather(*self.connections, return_exceptions=True)
            self.lookup_pool.shutdown(wait=False, cancel_futures=True)


async def serve(listener):
    server = Terminator()
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGHUP, setattr, server, 'snapshot', None)
    await server.serve(listener)


if __name__ == '__main__':
    if (os.geteuid() != 0 or os.environ.get('LISTEN_PID') != str(os.getpid())
            or os.environ.get('LISTEN_FDS') != '1'):
        raise SystemExit('one systemd listener required')
    with socket.socket(fileno=3) as listener:
        if (listener.family != socket.AF_INET or listener.type != socket.SOCK_STREAM
                or listener.getsockname() != ('127.0.0.1', 443)
                or not listener.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN)):
            raise SystemExit('invalid listener')
        listener.set_inheritable(False)
        asyncio.run(serve(listener))
