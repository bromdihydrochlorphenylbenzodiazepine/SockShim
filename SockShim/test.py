import ctypes as c
import socket
import select
import uuid
import os
from pathlib import Path
import sys
import time
import tempfile
from concurrent.futures import ThreadPoolExecutor

lib = c.CDLL(sys.argv[1])
state = c.c_void_p
handle = c.c_size_t
lib.s5_begin.argtypes = [c.c_char_p, c.c_ushort, c.c_uint32, c.POINTER(state)]
lib.s5_poll.argtypes = [state, c.POINTER(handle)]
lib.s5_free.argtypes = [state]
lib.s5_free.restype = None


def read_exact(conn, size):
    data = b""
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise EOFError()
        data += part
    return data


def serve(listener, case):
    with listener.accept()[0] as conn:
        conn.settimeout(2)
        if case == "local":
            conn.sendall(b"ok")
            return
        assert read_exact(conn, 3) == bytes([5, 1, 0])
        if case == "timeout":
            time.sleep(0.5)
            return
        conn.sendall(bytes([5]))
        time.sleep(0.02)
        conn.sendall(bytes([0]))
        assert read_exact(conn, 10) == bytes([5, 1, 0, 1, 192, 0, 2, 1, 1, 187])
        if case == "refused":
            conn.sendall(bytes([5, 5, 0, 1]) + bytes(6))
            return
        conn.sendall(bytes([5, 0, 0, 3, 3]) + b"a")
        time.sleep(0.02)
        conn.sendall(b"bc" + bytes(2) + b"ok")
        if case == "initial":
            assert read_exact(conn, 5) == b"start"


def check(case, expected, pool, listener):
    job = pool.submit(serve, listener, case)
    ctx, fd = state(), handle()
    dest = (b"127.0.0.1", listener.getsockname()[1]) if case == "local" else (b"192.0.2.1", 443)
    rc = lib.s5_begin(*dest, 250 if case == "timeout" else 2000, c.byref(ctx))
    assert rc == 0, rc
    try:
        while True:
            rc = lib.s5_poll(ctx, c.byref(fd))
            if rc != 10035:
                break
            time.sleep(0.002)
    finally:
        lib.s5_free(ctx)
    assert rc == expected, (case, rc)
    if not rc:
        with socket.socket(fileno=fd.value) as conn:
            conn.settimeout(2)
            assert read_exact(conn, 2) == b"ok"
    job.result()
    print(case, "OK")

proxy_host = "127.0.0.3"
lib.s5_hooks_init.argtypes = [c.c_uint32]
lib.s5_hooks_shutdown.argtypes = []
ws = c.WinDLL("ws2_32")
ws.connect.argtypes = [handle, c.c_void_p, c.c_int]
ws.WSAConnect.argtypes = ws.connect.argtypes + [c.c_void_p] * 4


def check_hook(api, case, expected, pool, listener):
    job = pool.submit(serve, listener, case)
    with socket.socket() as sock:
        if case == "nonblocking":
            sock.setblocking(False)
        addr = (socket.AF_INET.to_bytes(2, "little") +
                (443).to_bytes(2, "big") + socket.inet_aton("192.0.2.1") + bytes(8))
        extra = () if api == ws.connect else (None,) * 4
        rc = api(sock.fileno(), addr, len(addr), *extra)
        error = ws.WSAGetLastError() if rc == -1 else 0
        if case == "nonblocking":
            assert error == 10035, error
            assert not select.select([], [sock], [sock], 0)[1]
            assert select.select([], [sock], [sock], 2)[1]
            error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
        assert error == expected, (case, rc, error)
        if not error:
            assert sock.getpeername() == (proxy_host, proxy_port)
            sock.settimeout(2)
            assert read_exact(sock, 2) == b"ok"
    job.result()
    print(api.__name__, case, "OK")


ptr = c.c_void_p
word = c.c_uint32
target = ("192.0.2.1", 443)
address = b"\x02\x00\x01\xbb" + socket.inet_aton(target[0]) + bytes(8)


class Buffer(c.Structure):
    _fields_ = [("length", word), ("buf", ptr)]


class Overlapped(c.Structure):
    _fields_ = [("status", handle), ("bytes", handle), ("offset", word * 2), ("event", handle)]


class PollFD(c.Structure):
    _fields_ = [("fd", handle), ("events", c.c_short), ("revents", c.c_short)]


def check_cancel(listener):
    with socket.socket() as sock:
        sock.setblocking(False)
        assert sock.connect_ex(target) == 10035
        with listener.accept()[0] as control:
            control.settimeout(2)
            assert read_exact(control, 3) == bytes([5, 1, 0])
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 10035
            sock.close()
            assert control.recv(1) == b""
    print("cancel OK")


def check_poll(pool, listener):
    ws.WSAPoll.argtypes = [ptr, word, c.c_int]
    for case, expected in (("fragmented", 0), ("refused", 10061), ("timeout", 10060)):
        job = pool.submit(serve, listener, case)
        with socket.socket() as sock:
            sock.setblocking(False)
            assert sock.connect_ex(target) == 10035
            try:
                sock.send(b"early")
                raise AssertionError("early write")
            except BlockingIOError:
                pass
            item = PollFD(sock.fileno(), 0x10, 0)
            assert ws.WSAPoll(c.byref(item), 1, 2000) == 1
            assert item.revents & (1 if expected else 0x10)
            assert sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == expected
        job.result()
    print("WSAPoll OK")


kernel = c.WinDLL("kernel32", use_last_error=True)
kernel.CreateIoCompletionPort.argtypes = [handle, handle, handle, word]
kernel.CreateIoCompletionPort.restype = handle
kernel.GetQueuedCompletionStatus.argtypes = [handle, ptr, ptr, ptr, word]
kernel.CloseHandle.argtypes = [handle]
mapped_addr = b"\x17\x00" + address[2:4] + bytes(14) + b"\xff\xff" + address[4:8] + bytes(4)


def check_mapped(pool, listener):
    for api in (ws.connect, ws.WSAConnect):
        with socket.socket(socket.AF_INET6) as sock:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            job = pool.submit(serve, listener, "fragmented")
            extra = () if api == ws.connect else (None,) * 4
            assert api(sock.fileno(), mapped_addr, len(mapped_addr), *extra) == 0, ws.WSAGetLastError()
            assert sock.getpeername()[:2] == (f"::ffff:{proxy_host}", proxy_port)
            assert read_exact(sock, 2) == b"ok"
            job.result()
    with socket.socket(socket.AF_INET6) as sock:
        sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        job = pool.submit(serve, listener, "local")
        sock.connect((f"::ffff:{proxy_host}", proxy_port))
        assert read_exact(sock, 2) == b"ok"
        job.result()
    print("mapped IPv6 OK")


def check_fallback():
    # A binding made before init is invisible to the hook. The native provider
    # must send the original payload and complete the original OVERLAPPED once.
    with socket.socket() as listener, socket.socket() as sock:
        listener.bind(("127.0.0.2", 0))
        listener.listen()
        listener.settimeout(2)
        sock.bind(("127.0.0.1", 0))
        sock.setblocking(False)
        fd = sock.fileno()
        key = handle(0x1234567887654321).value
        port = kernel.CreateIoCompletionPort(fd, 0, key, 0)
        assert port
        assert lib.s5_hooks_init(1000) == 0
        try:
            api = get_connect_ex(fd)
            dest = (b"\x02\x00" + listener.getsockname()[1].to_bytes(2, "big")
                    + socket.inet_aton("127.0.0.2") + bytes(8))
            ov, n, out_key, out_ov = Overlapped(), word(), handle(), ptr()
            ok = api(fd, dest, len(dest), b"start", 5, None, c.byref(ov))
            assert ok or ws.WSAGetLastError() == 997, ws.WSAGetLastError()
            args = port, c.byref(n), c.byref(out_key), c.byref(out_ov)
            assert kernel.GetQueuedCompletionStatus(*args, 2000), c.get_last_error()
            assert out_ov.value == c.addressof(ov) and out_key.value == key
            assert ov.status == 0 and n.value == ov.bytes == 5
            with listener.accept()[0] as peer:
                peer.settimeout(2)
                assert read_exact(peer, 5) == b"start"
            assert not kernel.GetQueuedCompletionStatus(*args, 20)
            assert out_ov.value is None and c.get_last_error() == 258
        finally:
            sock.close()
            kernel.CloseHandle(port)
            assert lib.s5_hooks_shutdown() == 0
    print("ConnectEx pre-init IOCP fallback OK")


def get_connect_ex(fd):
    ws.WSAIoctl.argtypes = [handle, word, ptr, word, ptr, word, ptr, ptr, ptr]
    ws.WSAGetOverlappedResult.argtypes = [handle, ptr, ptr, c.c_int, ptr]
    ws.WSACreateEvent.restype = handle
    ws.WSACloseEvent.argtypes = [handle]
    guid = uuid.UUID("25a207b9-ddf3-4660-8ee9-76e58c74063e").bytes_le
    fn, n = ptr(), word()
    assert ws.WSAIoctl(fd, 0xc8000006, guid, 16, c.byref(fn), c.sizeof(fn), c.byref(n), None, None) == 0
    return c.WINFUNCTYPE(c.c_int, handle, ptr, c.c_int, ptr, word, ptr, ptr)(fn.value)


def check_ex(pool, listener, case, iocp=False, mapped=False):
    with socket.socket(socket.AF_INET6 if mapped else socket.AF_INET) as sock:
        if mapped:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        sock.bind(("::" if mapped else "0.0.0.0", 0))
        sock.setblocking(False)
        n, flags = word(), word()
        fd = sock.fileno()
        api = get_connect_ex(fd)
        key = handle(0x1234567887654321).value
        if iocp:
            port = kernel.CreateIoCompletionPort(fd, 0, key, 0)
            assert port, c.get_last_error()
        ov = Overlapped(event=0 if iocp else ws.WSACreateEvent())
        dest = mapped_addr if mapped else address
        payload = None if case == "empty" else b"start"
        length = len(payload or b"")
        job = pool.submit(serve, listener, case)
        try:
            assert not api(fd, dest, len(dest), payload, length, None if iocp else c.byref(n), c.byref(ov))
            assert ws.WSAGetLastError() == 997
            if iocp:
                out_key, out_ov = handle(), ptr()
                def dequeue(ms):
                    return kernel.GetQueuedCompletionStatus(port, c.byref(n), c.byref(out_key),
                                                            c.byref(out_ov), ms)
                ok = dequeue(2000)
                assert out_ov.value == c.addressof(ov), (out_ov.value, c.get_last_error())
                assert out_key.value == key
                assert ov.bytes == n.value
                assert bool(ok) == (ov.status == 0)
                transferred = n.value
                assert not dequeue(10) and out_ov.value is None and c.get_last_error() == 258
                n.value = transferred
            else:
                ok = ws.WSAGetOverlappedResult(fd, c.byref(ov), c.byref(n), True, c.byref(flags))
            if case == "refused":
                assert not ok and sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR) == 10061
            else:
                assert ok and n.value == length, (ok, n.value, ws.WSAGetLastError())
                sock.setsockopt(socket.SOL_SOCKET, 0x7010, None, 0)  # SO_UPDATE_CONNECT_CONTEXT
                sock.settimeout(2)
                assert read_exact(sock, 2) == b"ok"
        finally:
            if iocp:
                kernel.CloseHandle(port)
            else:
                ws.WSACloseEvent(ov.event)
        job.result()
    print("ConnectEx", case, "IOCP" if iocp else "event", "mapped" if mapped else "IPv4", "OK")


def udp_server(listener, relay):
    with listener.accept()[0] as conn:
        conn.settimeout(3)
        assert read_exact(conn, 3) == b"\x05\x01\x00"
        conn.sendall(b"\x05\x00")
        assert read_exact(conn, 10) == b"\x05\x03\x00\x01" + bytes(6)
        conn.sendall(b"\x05\x00\x00\x01" + bytes(4) + relay.getsockname()[1].to_bytes(2, "big"))
        for payload in (b"ping", b"", b"abcdef", b"abcdefgh", b"short", b"bad"):
            data, peer = relay.recvfrom(1024)
            assert data == b"\0\0\0\1" + address[4:8] + address[2:4] + payload, data
            if payload == b"bad":
                data = b"\0\0\1" + data[3:]
            relay.sendto(data, peer)
        assert conn.recv(1) == b""


def check_udp(pool, listener):
    ws.WSASendTo.argtypes = [handle, ptr, word, ptr, word, ptr, c.c_int, ptr, ptr]
    ws.WSARecvFrom.argtypes = [handle, ptr, word, ptr, ptr, ptr, ptr, ptr, ptr]
    def local():
        sock = socket.socket(type=socket.SOCK_DGRAM)
        sock.bind((proxy_host, 0))
        sock.settimeout(3)
        return sock
    with local() as relay, local() as peer, local() as sock:
        job = pool.submit(udp_server, listener, relay)
        assert sock.sendto(b"ping", target) == 4
        assert sock.recvfrom(4, socket.MSG_PEEK) == (b"ping", target)
        assert sock.recvfrom(4) == (b"ping", target)
        raw = b"\0\0\0\1" + bytes(8)
        assert sock.sendto(raw, peer.getsockname()) == len(raw)
        assert peer.recvfrom(32) == (raw, sock.getsockname())
        peer.sendto(raw, sock.getsockname())
        assert sock.recvfrom(32) == (raw, peer.getsockname())
        assert sock.sendto(b"", target) == 0
        assert sock.recvfrom(10) == (b"", target)
        a, b = c.create_string_buffer(b"ab"), c.create_string_buffer(b"cdef")
        bufs = (Buffer * 2)(Buffer(2, c.addressof(a)), Buffer(4, c.addressof(b)))
        n, flags, size, source = word(), word(), word(16), c.create_string_buffer(16)
        fd = sock.fileno()
        assert ws.WSASendTo(fd, bufs, 2, c.byref(n), 0, address, 16, None, None) == 0
        assert n.value == 6
        a.value, b.value = b"", b""
        assert select.select([sock], [], [], 2)[0]
        assert ws.WSARecvFrom(fd, bufs, 2, c.byref(n), c.byref(flags), source, c.byref(size), None, None) == 0
        assert n.value == 6 and a.value + b.value == b"abcdef" and source.raw == address
        many = (Buffer * 8)(*(Buffer(1, c.addressof(source) + i) for i in range(8)))
        source.raw = b"abcdefgh" + bytes(8)
        assert ws.WSASendTo(fd, many, 8, c.byref(n), 0, address, 16, None, None) == 0
        assert n.value == 8 and sock.recvfrom(8) == (b"abcdefgh", target)
        for data, error in ((b"short", 10040), (b"bad", 10043)):
            sock.sendto(data, target)
            try:
                sock.recvfrom(2)
                raise AssertionError("expected UDP error")
            except OSError as exc:
                assert exc.winerror == error, exc
    job.result()
    print("UDP OK")



fallback_test = sys.argv[2] == "1"
debug_build = sys.argv[3] == "1"
temp = tempfile.TemporaryDirectory()
os.environ["TMP"] = os.environ["TEMP"] = temp.name
log = Path(temp.name) / "s5_debug.log"
os.environ.pop("S5_DEBUG", None)
os.environ["S5_PROXY_HOST"] = proxy_host
os.environ["S5_PROXY_PORT"] = "2080"
for name, bad in (("HOST", "localhost"), ("PORT", "0"), ("PORT", "65536"), ("PORT", "8x")):
    var = "S5_PROXY_" + name
    saved = os.environ[var]
    os.environ[var] = bad
    assert lib.s5_hooks_init(300) == 10022
    ctx = state()
    assert lib.s5_begin(b"192.0.2.1", 443, 300, c.byref(ctx)) == 10022 and not ctx
    os.environ[var] = saved
assert lib.s5_hooks_init(300) == 0
assert lib.s5_hooks_shutdown() == 0
assert log.exists() == debug_build
with ThreadPoolExecutor(4) as threads:
    assert sorted(threads.map(lib.s5_hooks_init, [300] * 4)) == [0, 10037, 10037, 10037]
    assert all(rc == 0 for rc in threads.map(lambda _: lib.s5_hooks_shutdown(), range(4)))
os.environ["S5_DEBUG"] = "1"
if fallback_test:
    check_fallback()

with ThreadPoolExecutor(1) as pool:
    for remote, cases in [(False, [("local", 0)]), (True, [("fragmented", 0), ("refused", 10061), ("timeout", 10060)])]:
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            listener.bind((proxy_host if remote else "127.0.0.1", 0))
            if remote:
                proxy_port = listener.getsockname()[1]
                os.environ["S5_PROXY_PORT"] = str(proxy_port)
            listener.listen()
            listener.settimeout(3)
            for case, expected in cases:
                check(case, expected, pool, listener)

            if remote:
                assert lib.s5_hooks_init(0) == 10022
                assert lib.s5_hooks_init(300) == 0
                try:
                    assert lib.s5_hooks_init(300) == 10037
                    for api in (ws.connect, ws.WSAConnect):
                        for case, expected in cases + [("nonblocking", 0)]:
                            check_hook(api, case, expected, pool, listener)
                    check("fragmented", 0, pool, listener)
                    check_cancel(listener)
                    check_poll(pool, listener)
                    check_ex(pool, listener, "initial")
                    check_ex(pool, listener, "refused")
                    check_mapped(pool, listener)
                    check_ex(pool, listener, "empty", True)
                    check_ex(pool, listener, "initial", True)
                    check_ex(pool, listener, "refused", True)
                    check_ex(pool, listener, "initial", True, True)
                    check_udp(pool, listener)
                    with socket.socket(type=socket.SOCK_DGRAM) as udp:
                        udp.connect(("192.0.2.1", 443))
                        assert udp.getpeername() == ("192.0.2.1", 443)
                finally:
                    assert lib.s5_hooks_shutdown() == 0
                assert lib.s5_hooks_shutdown() == 0
                assert lib.s5_hooks_init(1000) == 0
                assert lib.s5_hooks_shutdown() == 0

records = [line for line in log.read_text().splitlines() if f"pid={os.getpid()} " in line]
assert any("s5_hooks_init" in line and "rc=0" in line for line in records)
for name in ("connect", "WSAConnect", "ConnectEx"):
    assert any(f" {name} fd=" in line and "family=AF_INET6 ip=::ffff:192.0.2.1 port=443" in line
               and "SOCK_STREAM" in line and "WSAGetLastError=" in line for line in records)
assert any("CreateIoCompletionPort fd=" in line and "tracked=1" in line for line in records)
if fallback_test:
    assert any("fallback=direct reason=no_event_or_known_iocp caller=" in line for line in records)
assert any(f"proxy={proxy_host}:{proxy_port} rc=0" in line for line in records)
temp.cleanup()
print("debug log OK")
