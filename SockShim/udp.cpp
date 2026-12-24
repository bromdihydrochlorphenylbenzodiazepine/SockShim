#include "internal.h"
#include <cstring>
#include <new>

namespace {
decltype(&sendto) realSendTo;
decltype(&recvfrom) realRecvFrom;
decltype(&WSASendTo) realWSASendTo;
decltype(&WSARecvFrom) realWSARecvFrom;
constexpr int header = 10;
constexpr int maxPacket = 65507;

struct Association {
    SOCKET fd, control;
    sockaddr_in relay;
    Association* next;
    ~Association() { realClose(control); }
};
SRWLOCK lock = SRWLOCK_INIT;
Association* list;

bool lookup(SOCKET fd, sockaddr_in& relay) {
    AcquireSRWLockShared(&lock);
    auto a = list;
    while (a && a->fd != fd) a = a->next;
    if (a) relay = a->relay;
    ReleaseSRWLockShared(&lock);
    return a != nullptr;
}

int associate(SOCKET fd, sockaddr_in& relay) {
    // A FIN or reset on the control connection ends the association.
    // Never reuse its relay port after that point.
    AcquireSRWLockExclusive(&lock);
    auto link = &list;
    while (*link && (*link)->fd != fd) link = &(*link)->next;
    auto old = *link;
    if (old) {
        char byte;
        int n = recv(old->control, &byte, 1, MSG_PEEK);
        if (n == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            relay = old->relay;
            ReleaseSRWLockExclusive(&lock);
            return 0;
        }
        *link = old->next;
    }
    ReleaseSRWLockExclusive(&lock);
    delete old;
    SOCKET control = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (control == INVALID_SOCKET) return WSAGetLastError();
    Association* item = new(std::nothrow) Association{fd, control, {}, nullptr};
    if (!item) { realClose(control); return WSAENOBUFS; }
    u_long mode = 1;
    auto proxy = proxyAddress;
    int error = 0;
    if (ioctlsocket(control, FIONBIO, &mode)) error = WSAGetLastError();
    else {
        bool pending = connect(control, reinterpret_cast<sockaddr*>(&proxy), sizeof(proxy)) != 0;
        if (pending && WSAGetLastError() != WSAEWOULDBLOCK) error = WSAGetLastError();
        else error = s5_tunnel(control, {}, pending, GetTickCount64() + timeoutMs, &item->relay);
    }
    if (error) { delete item; return error; }

    // Concurrent first sends can race. Keep just one control connection.
    AcquireSRWLockExclusive(&lock);
    auto a = list;
    while (a && a->fd != fd) a = a->next;
    if (!a) {
        item->next = list;
        list = a = item;
        item = nullptr;
    }
    relay = a->relay;
    ReleaseSRWLockExclusive(&lock);
    delete item;
    return 0;
}

bool udp(SOCKET fd) {
    WSAPROTOCOL_INFOW info{};
    int n = sizeof(info);
    return !getsockopt(fd, SOL_SOCKET, SO_PROTOCOL_INFOW, reinterpret_cast<char*>(&info), &n)
        && info.iAddressFamily == AF_INET && info.iProtocol == IPPROTO_UDP;
}

template<class Direct>
int transmit(SOCKET fd, WSABUF* buffers, DWORD count, DWORD* sent, DWORD flags,
             const sockaddr* to, int size, bool async, Direct direct) {
    if (!to || size < int(sizeof(sockaddr_in)) || to->sa_family != AF_INET || !udp(fd))
        return direct();
    sockaddr_in dest;
    std::memcpy(&dest, to, sizeof(dest));
    bool local;
    if (ntohl(dest.sin_addr.s_addr) >= 0xe0000000u) return direct();
    if (int e = s5_route(dest.sin_addr, local)) return fail(e);
    if (local) return direct();
    if (async) return fail(WSAEOPNOTSUPP);
    if (!buffers || !count || !sent) return fail(WSAEFAULT);
    int length = header;
    for (DWORD i = 0; i < count; ++i) {
        if (buffers[i].len > DWORD(maxPacket - length)) return fail(WSAEMSGSIZE);
        if (buffers[i].len && !buffers[i].buf) return fail(WSAEFAULT);
        length += buffers[i].len;
    }
    sockaddr_in relay{};
    if (int e = associate(fd, relay)) return fail(e);
    char prefix[header]{0, 0, 0, 1};
    std::memcpy(prefix + 4, &dest.sin_addr, 4);
    std::memcpy(prefix + 8, &dest.sin_port, 2);
    // Synchronous scatter/gather keeps common sends allocation-free.
    WSABUF parts[8];
    if (count < 8) {
        parts[0] = {header, prefix};
        std::memcpy(parts + 1, buffers, count * sizeof(WSABUF));
        DWORD n = 0;
        if (realWSASendTo(fd, parts, count + 1, &n, flags,
                          reinterpret_cast<sockaddr*>(&relay), sizeof(relay), nullptr, nullptr))
            return SOCKET_ERROR;
        *sent = n - header;
        return 0;
    }
    auto packet = new(std::nothrow) char[length];
    if (!packet) return fail(WSAENOBUFS);
    std::memcpy(packet, prefix, header);
    int pos = header;
    for (DWORD i = 0; i < count; ++i) {
        if (buffers[i].len) std::memcpy(packet + pos, buffers[i].buf, buffers[i].len);
        pos += buffers[i].len;
    }
    int n = realSendTo(fd, packet, length, flags, reinterpret_cast<sockaddr*>(&relay), sizeof(relay));
    int error = n < 0 ? WSAGetLastError() : 0;
    delete[] packet;
    if (error) return fail(error);
    *sent = n - header;
    return 0;
}

int WSAAPI sendHook(SOCKET fd, const char* data, int length, int flags, const sockaddr* to, int size) {
    if (length < 0) return fail(WSAEINVAL);
    WSABUF buf{ULONG(length), const_cast<char*>(data)};
    DWORD sent = 0;
    int rc = transmit(fd, &buf, 1, &sent, flags, to, size, false, [&] {
        int n = realSendTo(fd, data, length, flags, to, size);
        if (n < 0) return SOCKET_ERROR;
        sent = n;
        return 0;
    });
    return rc ? SOCKET_ERROR : int(sent);
}

int WSAAPI wsaSendHook(SOCKET fd, WSABUF* b, DWORD count, DWORD* sent, DWORD flags,
                      const sockaddr* to, int size, OVERLAPPED* ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    return transmit(fd, b, count, sent, flags, to, size, ov || cb, [&] {
        return realWSASendTo(fd, b, count, sent, flags, to, size, ov, cb);
    });
}

int receive(SOCKET fd, WSABUF* b, DWORD count, DWORD* received, DWORD* flags,
            sockaddr* from, int* size) {
    if (!b || !count || !received || !flags || (from && (!size || *size < int(sizeof(sockaddr_in)))))
        return fail(WSAEFAULT);
    for (DWORD i = 0; i < count; ++i)
        if (b[i].len && !b[i].buf) return fail(WSAEFAULT);

    // Read the complete datagram, even for short application buffers or MSG_PEEK.
    struct Storage {
        char* data = new(std::nothrow) char[maxPacket];
        ~Storage() {
            int error = WSAGetLastError();
            delete[] data;
            WSASetLastError(error);
        }
    } storage;
    char* packet = storage.data;
    if (!packet) return fail(WSAENOBUFS);
    sockaddr_in source{}, relay{};
    int len = sizeof(source);
    int n = realRecvFrom(fd, packet, maxPacket, *flags, reinterpret_cast<sockaddr*>(&source), &len);
    if (n < 0) return SOCKET_ERROR;
    int pos = 0;
    if (lookup(fd, relay) && source.sin_port == relay.sin_port &&
        source.sin_addr.s_addr == relay.sin_addr.s_addr) {
        if (n < header || std::memcmp(packet, "\0\0\0\1", 4)) return fail(WSAEPROTONOSUPPORT);
        std::memcpy(&source.sin_addr, packet + 4, 4);
        std::memcpy(&source.sin_port, packet + 8, 2);
        pos = header;
    }
    if (from) {
        std::memcpy(from, &source, sizeof(source));
        *size = sizeof(source);
    }
    *flags = 0;
    *received = 0;
    for (DWORD i = 0; i < count && pos < n; ++i) {
        DWORD part = b[i].len < DWORD(n - pos) ? b[i].len : DWORD(n - pos);
        if (part) std::memcpy(b[i].buf, packet + pos, part);
        *received += part;
        pos += part;
    }
    return pos == n ? 0 : fail(WSAEMSGSIZE);
}

int WSAAPI recvHook(SOCKET fd, char* data, int length, int flags, sockaddr* from, int* size) {
    if (!udp(fd)) return realRecvFrom(fd, data, length, flags, from, size);
    if (length < 0) return fail(WSAEINVAL);
    WSABUF buf{ULONG(length), data};
    DWORD received, opts = flags;
    return receive(fd, &buf, 1, &received, &opts, from, size) ? SOCKET_ERROR : int(received);
}

int WSAAPI wsaRecvHook(SOCKET fd, WSABUF* b, DWORD count, DWORD* received, DWORD* flags,
                      sockaddr* from, int* size, OVERLAPPED* ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (!udp(fd)) return realWSARecvFrom(fd, b, count, received, flags, from, size, ov, cb);
    if (ov || cb) return fail(WSAEOPNOTSUPP);
    return receive(fd, b, count, received, flags, from, size);
}
}

void releaseUdp(SOCKET fd) {
    AcquireSRWLockExclusive(&lock);
    auto link = &list;
    while (*link && fd != INVALID_SOCKET && (*link)->fd != fd) link = &(*link)->next;
    auto removed = *link;
    if (fd == INVALID_SOCKET) list = nullptr;
    else if (removed) {
        *link = removed->next;
        removed->next = nullptr;
    }
    ReleaseSRWLockExclusive(&lock);
    // Close control sockets outside the shared association lock.
    while (removed) {
        auto next = removed->next;
        delete removed;
        removed = next;
    }
}

bool installUdp() {
    return install("sendto", sendHook, realSendTo) && install("recvfrom", recvHook, realRecvFrom)
        && install("WSASendTo", wsaSendHook, realWSASendTo)
        && install("WSARecvFrom", wsaRecvHook, realWSARecvFrom);
}
