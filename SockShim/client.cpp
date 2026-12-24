#include "internal.h"
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <cstring>
#include <new>

enum class Phase { connecting, greeting, method, request, header, length, tail, ready, done };

struct S5 {
    SOCKET fd = INVALID_SOCKET;
    ULONGLONG deadline = 0;
    bool direct = false;
    Phase phase = Phase::connecting;
    unsigned char request[10]{5,1,0,1};
    unsigned char buf[257]{};
    int pos = 0, size = 0;
    int error = 0;
    bool owned = true;
    sockaddr_in* relay = nullptr;
    ~S5() { if (owned && fd != INVALID_SOCKET) closesocket(fd); }
    void target(const sockaddr_in& peer) {
        std::memcpy(request + 4, &peer.sin_addr, 4);
        std::memcpy(request + 8, &peer.sin_port, 2);
    }
    void next(Phase p, int n) { phase = p; pos = 0; size = n; }
};

sockaddr_in proxyAddress{};

int readProxy(sockaddr_in& peer) {
    char host[16], port[6];
    DWORD n = GetEnvironmentVariableA("S5_PROXY_HOST", host, sizeof(host));
    if (n >= sizeof(host) || InetPtonA(AF_INET, n ? host : S5_PROXY_HOST, &peer.sin_addr) != 1)
        return WSAEINVAL;
    n = GetEnvironmentVariableA("S5_PROXY_PORT", port, sizeof(port));
    if (n >= sizeof(port)) return WSAEINVAL;
    unsigned value = n ? 0 : S5_PROXY_PORT;
    for (DWORD i = 0; i < n; ++i) {
        if (port[i] < '0' || port[i] > '9') return WSAEINVAL;
        value = value * 10 + (port[i] - '0');
    }
    if (!value || value > 65535) return WSAEINVAL;
    peer.sin_family = AF_INET;
    peer.sin_port = htons(static_cast<u_short>(value));
    return 0;
}

int s5_route(in_addr addr, bool& direct) {
    const auto ip = ntohl(addr.s_addr);
    if (!ip || ip >= 0xe0000000u) return WSAEADDRNOTAVAIL;
    direct = (ip >> 24) == 127 || (ip >> 24) == 10 ||
             (ip >> 20) == 0xac1 || (ip >> 16) == 0xc0a8 ||
             (ip >> 16) == 0xa9fe;
    if (!direct) {
        MIB_IPFORWARDROW row{};
        DWORD rc = GetBestRoute(addr.s_addr, 0, &row);
        if (rc == NO_ERROR)
            direct = row.dwForwardType == MIB_IPROUTE_TYPE_DIRECT && row.dwForwardMask != 0;
        else if (rc != ERROR_NOT_FOUND && rc != ERROR_NETWORK_UNREACHABLE)
            return WSAENETUNREACH;
    }
    return 0;
}

S5_API int s5_begin(const char* ipv4, unsigned short port, DWORD timeout_ms, S5** out) {
    if (!out) return WSAEINVAL;
    *out = nullptr;
    sockaddr_in peer{};
    peer.sin_family = AF_INET;
    peer.sin_port = htons(port);
    if (!ipv4 || !port || !timeout_ms || InetPtonA(AF_INET, ipv4, &peer.sin_addr) != 1)
        return WSAEINVAL;
    bool direct = false;
    if (int e = s5_route(peer.sin_addr, direct)) return e;
    sockaddr_in proxy = proxyAddress;
    if (!direct && !proxy.sin_family) {
        if (int e = readProxy(proxy)) return e;
    }
    auto s = new(std::nothrow) S5;
    if (!s) return WSAENOBUFS;
    s->deadline = GetTickCount64() + timeout_ms;
    s->direct = direct;
    if (!direct) {
        s->target(peer);
        peer = proxy;
    }
    s->fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long mode = 1;
    if (s->fd == INVALID_SOCKET || ioctlsocket(s->fd, FIONBIO, &mode) == SOCKET_ERROR) {
        int e = WSAGetLastError();
        delete s;
        return e;
    }
    if (connect(s->fd, reinterpret_cast<sockaddr*>(&peer), sizeof(peer)) == SOCKET_ERROR) {
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK) { delete s; return e; }
    } else s->next(direct ? Phase::ready : Phase::greeting, 3);
    *out = s;
    return 0;
}

static int advance(S5& s, SOCKET* out) {
    static constexpr unsigned char hello[]{5,1,0};
    static constexpr int errors[]{0, WSAECONNABORTED, WSAEACCES, WSAENETUNREACH,
        WSAEHOSTUNREACH, WSAECONNREFUSED, WSAETIMEDOUT, WSAEOPNOTSUPP, WSAEAFNOSUPPORT};
    for (;;) {
        if (s.phase == Phase::done) return WSAEINVAL;
        const auto now = GetTickCount64();
        if (now >= s.deadline) return WSAETIMEDOUT;
        if (s.phase == Phase::ready) {
            *out = s.fd;
            s.fd = INVALID_SOCKET;
            s.phase = Phase::done;
            return 0;
        }
        const bool connecting = s.phase == Phase::connecting;
        const bool writing = s.phase == Phase::greeting || s.phase == Phase::request;
        if (connecting || !s.owned) {
            fd_set io{}, ex{};
            FD_SET(s.fd, &io);
            if (connecting) FD_SET(s.fd, &ex);
            const auto ms = s.owned ? 0 : s.deadline - now;
            timeval wait{static_cast<long>(ms / 1000), static_cast<long>(ms % 1000 * 1000)};
            int n = select(0, connecting || writing ? nullptr : &io,
                           connecting || writing ? &io : nullptr, connecting ? &ex : nullptr, &wait);
            if (n == SOCKET_ERROR) return WSAGetLastError();
            if (!n) return s.owned ? WSAEWOULDBLOCK : WSAETIMEDOUT;
            if (connecting) {
                int err = 0, len = sizeof(err);
                if (getsockopt(s.fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&err), &len))
                    return WSAGetLastError();
                if (err) return err;
                if (FD_ISSET(s.fd, &ex)) return WSAECONNABORTED;
                s.next(s.direct ? Phase::ready : Phase::greeting, 3);
                continue;
            }
        }
        int n;
        if (writing) {
            const auto* data = s.phase == Phase::greeting ? hello : s.request;
            n = send(s.fd, reinterpret_cast<const char*>(data + s.pos), s.size - s.pos, 0);
        } else {
            n = recv(s.fd, reinterpret_cast<char*>(s.buf + s.pos), s.size - s.pos, 0);
        }
        if (n == SOCKET_ERROR) return WSAGetLastError();
        if (!n) return WSAECONNRESET;
        s.pos += n;
        if (s.pos < s.size) continue;
        switch (s.phase) {
        case Phase::greeting: s.next(Phase::method, 2); break;
        case Phase::method:
            if (s.buf[0] != 5 || s.buf[1] != 0) return WSAEACCES;
            s.next(Phase::request, 10); break;
        case Phase::request: s.next(Phase::header, 4); break;
        case Phase::header:
            if (s.buf[0] != 5 || s.buf[2]) return WSAEPROTONOSUPPORT;
            if (s.buf[1]) return s.buf[1] <= 8 ? errors[s.buf[1]] : WSAECONNABORTED;
            if (s.relay && s.buf[3] != 1) return WSAEAFNOSUPPORT;
            if (s.buf[3] == 1) s.next(Phase::tail, 6);
            else if (s.buf[3] == 4) s.next(Phase::tail, 18);
            else if (s.buf[3] == 3) s.next(Phase::length, 1);
            else return WSAEAFNOSUPPORT;
            break;
        case Phase::length:
            if (!s.buf[0]) return WSAEINVAL;
            s.next(Phase::tail, s.buf[0] + 2); break;
        case Phase::tail:
            if (s.relay) {
                *s.relay = proxyAddress;
                in_addr address{};
                std::memcpy(&address, s.buf, 4);
                if (address.s_addr) s.relay->sin_addr = address;
                std::memcpy(&s.relay->sin_port, s.buf + 4, 2);
                if (!s.relay->sin_port) return WSAEINVAL;
            }
            s.next(Phase::ready, 0); break;
        default: return WSAEINVAL;
        }
    }
}

int s5_tunnel(SOCKET fd, const sockaddr_in& destination, bool connecting, ULONGLONG deadline, sockaddr_in* relay) {
    S5 state;
    state.owned = false;
    state.fd = fd;
    state.deadline = deadline;
    state.target(destination);
    state.relay = relay;
    if (relay) state.request[1] = 3;
    if (!connecting) state.next(Phase::greeting, 3);
    int rc;
    do { rc = advance(state, &fd); } while (rc == WSAEWOULDBLOCK);
    return rc;
}

S5_API int s5_poll(S5* s, SOCKET* out) {
    if (!s || !out) return WSAEINVAL;
    *out = INVALID_SOCKET;
    if (s->error) return s->error;
    int rc = advance(*s, out);
    if (rc != WSAEWOULDBLOCK) s->error = rc;
    return rc;
}

S5_API void s5_free(S5* state) { delete state; }

static DWORD WINAPI InitThread(LPVOID) {
    s5_hooks_init(10000);
    return 0;
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(hModule);
        HANDLE hThread = CreateThread(nullptr, 0, InitThread, nullptr, 0, nullptr);
        if (hThread) CloseHandle(hThread);
    } else if (reason == DLL_PROCESS_DETACH) {
        s5_hooks_shutdown();
    }
    return TRUE;
}