#include "internal.h"
#include <mswsock.h>
#include <ws2tcpip.h>
#include <cstdio>
#include <cstddef>
#include <cstdarg>
#include <cstring>
#include <new>
#include <intrin.h>

DWORD timeoutMs;
decltype(&closesocket) realClose;

namespace {
bool initialized;
bool debugLog;
SRWLOCK lifecycle = SRWLOCK_INIT;
decltype(&connect) realConnect;
decltype(&WSAConnect) realWSAConnect;
decltype(&WSAIoctl) realIoctl;
decltype(&select) realSelect;
decltype(&WSAPoll) realPoll;
decltype(&getsockopt) realOption;
decltype(&send) realSend;
decltype(&recv) realRecv;
decltype(&WSASend) realWSASend;
decltype(&WSARecv) realWSARecv;
thread_local bool internal;

void logLine(const char* fmt, ...) {
    if (!debugLog) return;
    int saved = WSAGetLastError();
    wchar_t path[MAX_PATH + 16];
    DWORD len = GetTempPathW(MAX_PATH, path);
    if (len && len < MAX_PATH) {
        std::memcpy(path + len, L"s5_debug.log", sizeof(L"s5_debug.log"));
        HANDLE file = CreateFileW(path, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE |
                                  FILE_SHARE_DELETE, nullptr, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (file != INVALID_HANDLE_VALUE) {
            SYSTEMTIME t;
            GetLocalTime(&t);
            char line[512];
            int pos = std::snprintf(line, sizeof(line),
                "%04u-%02u-%02u %02u:%02u:%02u.%03u pid=%lu tid=%lu ",
                t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds,
                GetCurrentProcessId(), GetCurrentThreadId());
            va_list args;
            va_start(args, fmt);
            int n = std::vsnprintf(line + pos, sizeof(line) - pos, fmt, args);
            va_end(args);
            if (n > 0 && pos + n + 2 <= int(sizeof(line))) {
                std::memcpy(line + pos + n, "\r\n", 2);
                DWORD written;
                WriteFile(file, line, pos + n + 2, &written, nullptr);
            }
            CloseHandle(file);
        }
    }
    WSASetLastError(saved);
}

struct Trace {
    const char* api;
    SOCKET fd;
    const char* family = "unknown";
    char ip[INET6_ADDRSTRLEN] = "?";
    int port = 0, type = 0;

    Trace(const char* name, SOCKET s, const sockaddr* addr, int len) : api(name), fd(s) {
        if (!debugLog) return;
        int saved = WSAGetLastError();
        int n = sizeof(type);
        realOption(fd, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &n);
        if (addr && len >= int(sizeof(sockaddr_in)) && addr->sa_family == AF_INET) {
            auto a = reinterpret_cast<const sockaddr_in*>(addr);
            family = "AF_INET";
            port = ntohs(a->sin_port);
            InetNtopA(AF_INET, &a->sin_addr, ip, sizeof(ip));
        } else if (addr && len >= int(sizeof(sockaddr_in6)) && addr->sa_family == AF_INET6) {
            auto a = reinterpret_cast<const sockaddr_in6*>(addr);
            family = "AF_INET6";
            port = ntohs(a->sin6_port);
            InetNtopA(AF_INET6, &a->sin6_addr, ip, sizeof(ip));
        }
        WSASetLastError(saved);
    }
    int finish(int rc) const {
        if (!debugLog) return rc;
        int error = WSAGetLastError();
        logLine("%s fd=%zu family=%s ip=%s port=%d type=%d(%s) rc=%d WSAGetLastError=%d",
                api, fd, family, ip, port, type,
                type == SOCK_STREAM ? "SOCK_STREAM" : type == SOCK_DGRAM ? "SOCK_DGRAM" : "other",
                rc, error);
        return rc;
    }
};

// The public enqueue API only posts success. Use the native queue operation
// for failures so both GetQueuedCompletionStatus and its Ex variant see them.
using QueueCompletion = LONG (NTAPI*)(HANDLE, PVOID, PVOID, LONG, ULONG_PTR);
QueueCompletion queueCompletion;
decltype(&CreateIoCompletionPort) realCreatePort;
struct Binding {
    SOCKET fd;
    HANDLE port;
    ULONG_PTR key;
    Binding* next;
};
SRWLOCK portLock = SRWLOCK_INIT;
Binding* ports;

HANDLE WINAPI createPortHook(HANDLE file, HANDLE existing, ULONG_PTR key, DWORD concurrency) {
    HANDLE port = realCreatePort(file, existing, key, concurrency);
    if (!port || file == INVALID_HANDLE_VALUE) return port;
    DWORD saved = GetLastError();
    SOCKET fd = reinterpret_cast<SOCKET>(file);
    int type, size = sizeof(type);
    if (!realOption(fd, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &size) &&
        type == SOCK_STREAM) {
        AcquireSRWLockExclusive(&portLock);
        auto b = new(std::nothrow) Binding{fd, port, key, ports};
        if (b) ports = b;
        ReleaseSRWLockExclusive(&portLock);
        logLine("CreateIoCompletionPort fd=%zu tracked=%d", fd, b != nullptr);
    }
    SetLastError(saved);
    return port;
}

void forgetPort(SOCKET fd) {
    AcquireSRWLockExclusive(&portLock);
    auto link = &ports;
    while (*link) {
        auto b = *link;
        if (fd == INVALID_SOCKET || b->fd == fd) {
            *link = b->next;
            delete b;
        } else link = &b->next;
    }
    ReleaseSRWLockExclusive(&portLock);
}

bool installPort() {
    queueCompletion = reinterpret_cast<QueueCompletion>(
        GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtSetIoCompletion"));
    auto module = GetModuleHandleW(L"kernelbase.dll");
    auto name = module && GetProcAddress(module, "CreateIoCompletionPort")
        ? L"kernelbase.dll" : L"kernel32.dll";
    if (!queueCompletion) return false;
    auto rc = MH_CreateHookApi(name, "CreateIoCompletionPort",
        reinterpret_cast<void*>(createPortHook), reinterpret_cast<void**>(&realCreatePort));
    logLine("CreateIoCompletionPort module=%s hook=%d",
            module && GetModuleHandleW(name) == module ? "kernelbase" : "kernel32", int(rc));
    return rc == MH_OK;
}

struct ProxyAddress {
    sockaddr_in v4 = proxyAddress;
    sockaddr_in6 v6{};
    const sockaddr* address;
    int size;
    explicit ProxyAddress(int family) {
        if (family == AF_INET6) {
            v6.sin6_family = AF_INET6;
            v6.sin6_port = v4.sin_port;
            v6.sin6_addr.s6_addr[10] = v6.sin6_addr.s6_addr[11] = 0xff;
            std::memcpy(v6.sin6_addr.s6_addr + 12, &v4.sin_addr, 4);
            address = reinterpret_cast<const sockaddr*>(&v6);
            size = sizeof(v6);
        } else {
            address = reinterpret_cast<const sockaddr*>(&v4);
            size = sizeof(v4);
        }
    }
};


struct Job {
    SOCKET fd;
    sockaddr_in dest;
    ULONGLONG deadline;
    HANDLE thread = nullptr;
    int result = WSAEWOULDBLOCK;
    Job* next = nullptr;
    OVERLAPPED* user = nullptr;
    OVERLAPPED native{};
    HANDLE event = nullptr;
    char* data = nullptr;
    DWORD length = 0;
    HANDLE port = nullptr;
    ULONG_PTR key = 0;
    bool cancelled = false;
    ~Job() {
        if (port) CloseHandle(port);
        if (event) CloseHandle(event);
        if (thread) CloseHandle(thread);
    }
};
SRWLOCK lock = SRWLOCK_INIT;
Job* jobs;

bool hasJobs() {
    AcquireSRWLockShared(&lock);
    bool active = jobs != nullptr;
    ReleaseSRWLockShared(&lock);
    return active;
}

int status(SOCKET fd) {
    if (internal) return 0;
    AcquireSRWLockShared(&lock);
    auto j = jobs;
    while (j && j->fd != fd) j = j->next;
    int result = j ? j->result : 0;
    ReleaseSRWLockShared(&lock);
    return result;
}

// An unknown association is different from a known port we failed to duplicate.
enum class CompletionMode { tracked, unknown, invalid };

CompletionMode capturePort(Job& job, OVERLAPPED* ov) {
    // Low bit set suppresses IOCP even when an event and port both exist.
    if (ULONG_PTR(ov->hEvent) & 1)
        return ULONG_PTR(ov->hEvent) == 1 ? CompletionMode::invalid : CompletionMode::tracked;
    AcquireSRWLockShared(&portLock);
    auto b = ports;
    while (b && b->fd != job.fd) b = b->next;
    auto mode = ov->hEvent ? CompletionMode::tracked : CompletionMode::unknown;
    if (b) {
        job.key = b->key;
        auto self = GetCurrentProcess();
        mode = DuplicateHandle(self, b->port, self, &job.port, 0, FALSE, DUPLICATE_SAME_ACCESS)
            ? CompletionMode::tracked : CompletionMode::invalid;
    }
    ReleaseSRWLockShared(&portLock);
    return mode;
}

void cancelNative(Job& j) {
    CancelIoEx(reinterpret_cast<HANDLE>(j.fd), &j.native);
    WaitForSingleObject(j.event, INFINITE);
}

int finishNative(Job& j) {
    auto now = GetTickCount64();
    if (WaitForSingleObject(j.event, now < j.deadline ? DWORD(j.deadline - now) : 0) != WAIT_OBJECT_0) {
        cancelNative(j);
        return WSAETIMEDOUT;
    }
    DWORD bytes, flags = 0;
    if (!WSAGetOverlappedResult(j.fd, &j.native, &bytes, FALSE, &flags) ||
        setsockopt(j.fd, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, nullptr, 0))
        return WSAGetLastError();
    return 0;
}

DWORD WINAPI handshake(void* arg) {
    internal = true;
    auto& j = *static_cast<Job*>(arg);
    int rc = j.user ? finishNative(j) : 0;
    if (!rc) rc = s5_tunnel(j.fd, j.dest, !j.user, j.deadline);
    DWORD sent = 0;
    while (!rc && sent < j.length) {
        auto now = GetTickCount64();
        if (now >= j.deadline) { rc = WSAETIMEDOUT; break; }
        DWORD ms = DWORD(j.deadline - now);
        WSAPOLLFD item{j.fd, POLLWRNORM, 0};
        int ready = realPoll(&item, 1, ms > INT_MAX ? INT_MAX : int(ms));
        if (ready <= 0) { rc = ready ? WSAGetLastError() : WSAETIMEDOUT; break; }
        int n = realSend(j.fd, j.data + sent, int(j.length - sent), 0);
        if (n <= 0) {
            rc = n ? WSAGetLastError() : WSAECONNRESET;
            if (rc == WSAEWOULDBLOCK) rc = 0;
        } else sent += n;
    }
    if (rc) shutdown(j.fd, SD_BOTH);
    AcquireSRWLockExclusive(&lock);
    if (j.cancelled) rc = WSA_OPERATION_ABORTED;
    j.result = rc;
    logLine("handshake fd=%zu api=%s result=%d bytes=%lu iocp=%d", j.fd,
            j.user ? "ConnectEx" : "connect/WSAConnect", rc, sent, j.port != nullptr);
    if (j.user) {
        CloseHandle(j.event);
        j.event = nullptr;
        HANDLE event = reinterpret_cast<HANDLE>(ULONG_PTR(j.user->hEvent) & ~ULONG_PTR(1));
        j.user->InternalHigh = sent;
        // NTSTATUS for WSAGetOverlappedResult. SO_ERROR retains the exact SOCKS reply.
        ULONG code = !rc ? 0 : rc == WSAETIMEDOUT ? 0xc00000b5u :
                     rc == WSA_OPERATION_ABORTED ? 0xc0000120u :
                     rc == WSAENETUNREACH ? 0xc000023cu :
                     rc == WSAEHOSTUNREACH ? 0xc000023du :
                     rc == WSAEACCES ? 0xc0000022u :
                     rc == WSAECONNREFUSED ? 0xc0000236u : 0xc0000241u;
#ifdef _WIN64
        InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&j.user->Internal), code);
#else
        InterlockedExchange(reinterpret_cast<volatile LONG*>(&j.user->Internal), LONG(code));
#endif
        if (event) SetEvent(event);
        if (j.port) {
            LONG result = queueCompletion(j.port, reinterpret_cast<void*>(j.key), j.user, LONG(code), sent);
            if (result < 0) logLine("IOCP fd=%zu enqueue failure=0x%lx", j.fd, result);
            CloseHandle(j.port);
            j.port = nullptr;
        }
    }
    ReleaseSRWLockExclusive(&lock);
    return 0;
}

int launch(Job* j) {
    AcquireSRWLockExclusive(&lock);
    j->thread = CreateThread(nullptr, 0, handshake, j, 0, nullptr);
    if (j->thread) {
        j->next = jobs;
        jobs = j;
        ReleaseSRWLockExclusive(&lock);
        return 0;
    }
    ReleaseSRWLockExclusive(&lock);
    if (j->user) {
        cancelNative(*j);
        j->user->Internal = 0xc000009au;
    }
    shutdown(j->fd, SD_BOTH);
    delete j;
    return WSAENOBUFS;
}

void releaseJobs(SOCKET fd) {
    for (;;) {
        AcquireSRWLockExclusive(&lock);
        auto link = &jobs;
        while (*link && fd != INVALID_SOCKET && (*link)->fd != fd) link = &(*link)->next;
        auto j = *link;
        bool pending = j && j->result == WSAEWOULDBLOCK;
        if (pending) j->cancelled = true;
        if (j) *link = j->next;
        ReleaseSRWLockExclusive(&lock);
        if (!j) break;
        if (pending) {
            if (j->user) CancelIoEx(reinterpret_cast<HANDLE>(j->fd), &j->native);
            shutdown(j->fd, SD_BOTH);
        }
        WaitForSingleObject(j->thread, INFINITE);
        delete j;
        if (fd != INVALID_SOCKET) break;
    }
}

int WSAAPI closeHook(SOCKET fd) {
    if (fd != INVALID_SOCKET) {
        releaseJobs(fd);
        releaseUdp(fd);
        forgetPort(fd);
    }
    return realClose(fd);
}

int route(SOCKET fd, const sockaddr* addr, int len, sockaddr_in& dest, bool& direct) {
    direct = true;
    if (!addr || len < int(sizeof(dest))) return 0;
    if (addr->sa_family == AF_INET6 && len >= int(sizeof(sockaddr_in6))) {
        auto a = reinterpret_cast<const sockaddr_in6*>(addr);
        if (!IN6_IS_ADDR_V4MAPPED(&a->sin6_addr)) return 0;
        dest.sin_family = AF_INET;
        dest.sin_port = a->sin6_port;
        std::memcpy(&dest.sin_addr, a->sin6_addr.s6_addr + 12, 4);
    } else if (addr->sa_family == AF_INET) {
        std::memcpy(&dest, addr, sizeof(dest));
    } else return 0;
    WSAPROTOCOL_INFOW info{};
    int size = sizeof(info);
    if (realOption(fd, SOL_SOCKET, SO_PROTOCOL_INFOW, reinterpret_cast<char*>(&info), &size))
        return WSAGetLastError();
    if (info.iAddressFamily != addr->sa_family || info.iProtocol != IPPROTO_TCP) return 0;
    // Internal TCP connections to a remote proxy must not be tunneled again.
    if (dest.sin_addr.s_addr == proxyAddress.sin_addr.s_addr &&
        dest.sin_port == proxyAddress.sin_port) return 0;
    if (int e = s5_route(dest.sin_addr, direct)) return e;
    if (!direct && !dest.sin_port) return WSAEINVAL;
    if (status(fd)) return WSAEALREADY;
    return 0;
}

template<class Call>
int redirect(SOCKET fd, const sockaddr* addr, int len, bool extended, Call call) {
    sockaddr_in dest{};
    bool direct;
    if (int e = route(fd, addr, len, dest, direct)) return fail(e);
    if (direct) return call(addr, len);
    if (extended) return fail(WSAEOPNOTSUPP);
    ProxyAddress proxy(addr->sa_family);
    auto deadline = GetTickCount64() + timeoutMs;
    if (call(proxy.address, proxy.size)) {
        if (WSAGetLastError() != WSAEWOULDBLOCK) return SOCKET_ERROR;
        auto j = new(std::nothrow) Job{fd, dest, deadline};
        if (!j) { shutdown(fd, SD_BOTH); return fail(WSAENOBUFS); }
        if (int e = launch(j)) return fail(e);
        return fail(WSAEWOULDBLOCK);
    }
    if (int e = s5_tunnel(fd, dest, false, deadline)) {
        shutdown(fd, SD_BOTH);
        return fail(e);
    }
    return 0;
}

int WSAAPI connectHook(SOCKET fd, const sockaddr* addr, int len) {
    Trace trace("connect", fd, addr, len);
    return trace.finish(redirect(fd, addr, len, false, [=](const sockaddr* a, int n) {
        return realConnect(fd, a, n);
    }));
}

int WSAAPI wsaConnectHook(SOCKET fd, const sockaddr* addr, int len,
                           LPWSABUF data, LPWSABUF reply, LPQOS sq, LPQOS gq) {
    Trace trace("WSAConnect", fd, addr, len);
    return trace.finish(redirect(fd, addr, len, data || reply || sq || gq, [=](const sockaddr* a, int n) {
        return realWSAConnect(fd, a, n, data, reply, sq, gq);
    }));
}

void logFallback(SOCKET fd, void* caller) {
    if (!debugLog) return;
    int saved = WSAGetLastError();
    HMODULE module = nullptr;
    char path[MAX_PATH]{};
    const char* name = "unknown";
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS |
                           GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                           static_cast<const char*>(caller), &module) &&
        GetModuleFileNameA(module, path, sizeof(path)) < sizeof(path) && path[0]) {
        auto slash = std::strrchr(path, '\\');
        name = slash ? slash + 1 : path;
    }
    logLine("ConnectEx fd=%zu fallback=direct reason=no_event_or_known_iocp caller=%s+0x%zx",
            fd, name, ULONG_PTR(caller) - ULONG_PTR(module));
    WSASetLastError(saved);
}

const GUID connectId = WSAID_CONNECTEX;
BOOL connectExImpl(SOCKET fd, const sockaddr* addr, int len, void* data,
                          DWORD length, DWORD* sent, OVERLAPPED* ov, void* caller) {
    LPFN_CONNECTEX native = nullptr;
    DWORD bytes;
    GUID id = connectId;
    if (realIoctl(fd, SIO_GET_EXTENSION_FUNCTION_POINTER, &id, sizeof(id), &native,
                  sizeof(native), &bytes, nullptr, nullptr)) return FALSE;
    sockaddr_in dest{};
    bool direct;
    if (int e = route(fd, addr, len, dest, direct)) { fail(e); return FALSE; }
#ifdef S5_TEST_FALLBACK
    // Exercise the remote branch against a loopback-only test server.
    if (ntohl(dest.sin_addr.s_addr) == 0x7f000002u) direct = false;
#endif
    if (direct) return native(fd, addr, len, data, length, sent, ov);
    if (!ov) { fail(WSAEINVAL); return FALSE; }
    auto j = new(std::nothrow) Job{fd, dest, GetTickCount64() + timeoutMs};
    if (!j) { fail(WSAENOBUFS); return FALSE; }
    auto mode = capturePort(*j, ov);
    if (mode == CompletionMode::unknown) {
        // Only Winsock can deliver the original completion in this case.
        // No proxy I/O has started and the caller's OVERLAPPED is untouched.
        delete j;
        logFallback(fd, caller);
        return native(fd, addr, len, data, length, sent, ov);
    }
    if (mode == CompletionMode::invalid || (length && !data) || length > INT_MAX) {
        delete j;
        fail(WSAEINVAL);
        return FALSE;
    }
    j->event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!j->event || (ov->hEvent && !ResetEvent(reinterpret_cast<HANDLE>(ULONG_PTR(ov->hEvent) & ~ULONG_PTR(1))))) {
        delete j;
        fail(WSAEINVAL);
        return FALSE;
    }
    j->native.hEvent = reinterpret_cast<HANDLE>(ULONG_PTR(j->event) | 1);
    j->user = ov;
    j->data = static_cast<char*>(data);
    j->length = length;
    ProxyAddress proxy(addr->sa_family);
    if (native(fd, proxy.address, proxy.size, nullptr, 0, &bytes, &j->native))
        SetEvent(j->event);
    else if (int e = WSAGetLastError(); e != WSA_IO_PENDING) {
        delete j;
        fail(e);
        return FALSE;
    }
    ov->Internal = 0x103; // STATUS_PENDING
    ov->InternalHigh = 0;
    if (sent) *sent = 0;
    int e = launch(j);
    fail(e ? e : WSA_IO_PENDING);
    return FALSE;
}

BOOL PASCAL connectExHook(SOCKET fd, const sockaddr* addr, int len, void* data,
                          DWORD length, DWORD* sent, OVERLAPPED* ov) {
    Trace trace("ConnectEx", fd, addr, len);
#ifdef _MSC_VER
    void* caller = _ReturnAddress();
#else
    void* caller = __builtin_return_address(0);
#endif
    return trace.finish(connectExImpl(fd, addr, len, data, length, sent, ov, caller));
}

int WSAAPI ioctlHook(SOCKET fd, DWORD code, void* in, DWORD ni, void* out, DWORD no,
                     DWORD* bytes, OVERLAPPED* ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    bool match = code == SIO_GET_EXTENSION_FUNCTION_POINTER && in && ni == sizeof(GUID)
        && !std::memcmp(in, &connectId, ni) && out && no >= sizeof(LPFN_CONNECTEX);
    int rc = realIoctl(fd, code, in, ni, out, no, bytes, ov, cb);
    if (!rc && match) *static_cast<LPFN_CONNECTEX*>(out) = connectExHook;
    return rc;
}

int WSAAPI optionHook(SOCKET fd, int level, int name, char* value, int* size) {
    if (level == SOL_SOCKET && name == SO_ERROR && value && size && *size >= int(sizeof(int))) {
        if (int e = status(fd)) {
            std::memcpy(value, &e, sizeof(e));
            *size = sizeof(e);
            return 0;
        }
    }
    return realOption(fd, level, name, value, size);
}

int WSAAPI sendHook(SOCKET fd, const char* b, int n, int flags) {
    if (int e = status(fd)) return fail(e);
    return realSend(fd, b, n, flags);
}
int WSAAPI recvHook(SOCKET fd, char* b, int n, int flags) {
    if (int e = status(fd)) return fail(e);
    return realRecv(fd, b, n, flags);
}
int WSAAPI wsaSendHook(SOCKET fd, WSABUF* b, DWORD n, DWORD* sent, DWORD flags,
                       OVERLAPPED* ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (int e = status(fd)) return fail(e);
    return realWSASend(fd, b, n, sent, flags, ov, cb);
}
int WSAAPI wsaRecvHook(SOCKET fd, WSABUF* b, DWORD n, DWORD* received, DWORD* flags,
                       OVERLAPPED* ov, LPWSAOVERLAPPED_COMPLETION_ROUTINE cb) {
    if (int e = status(fd)) return fail(e);
    return realWSARecv(fd, b, n, received, flags, ov, cb);
}

// Winsock callers can allocate fd_sets larger than FD_SETSIZE.
struct SetCopy {
    fd_set* input;
    fd_set* active = nullptr;
    fd_set* failed = nullptr;
    explicit SetCopy(fd_set* set) : input(set) {
        if (!set) return;
        size_t count = set->fd_count > FD_SETSIZE ? set->fd_count : FD_SETSIZE;
        if (count > (SIZE_MAX / 2 - offsetof(fd_set, fd_array)) / sizeof(SOCKET)) return;
        size_t bytes = offsetof(fd_set, fd_array) + sizeof(SOCKET) * count;
        active = static_cast<fd_set*>(HeapAlloc(GetProcessHeap(), 0, bytes * 2));
        if (active) failed = reinterpret_cast<fd_set*>(reinterpret_cast<char*>(active) + bytes);
    }
    ~SetCopy() { if (active) HeapFree(GetProcessHeap(), 0, active); }
    bool split(bool exception) {
        if (!input) return false;
        active->fd_count = failed->fd_count = 0;
        for (u_int i = 0; i < input->fd_count; ++i) {
            SOCKET fd = input->fd_array[i];
            int e = status(fd);
            if (!e) active->fd_array[active->fd_count++] = fd;
            else if (exception && e != WSAEWOULDBLOCK) failed->fd_array[failed->fd_count++] = fd;
        }
        return active->fd_count != input->fd_count;
    }
    bool any() const { return active && active->fd_count; }
    int publish() {
        if (!input) return 0;
        input->fd_count = active->fd_count + failed->fd_count;
        std::memcpy(input->fd_array, active->fd_array, active->fd_count * sizeof(SOCKET));
        std::memcpy(input->fd_array + active->fd_count, failed->fd_array, failed->fd_count * sizeof(SOCKET));
        return input->fd_count;
    }
};

int WSAAPI selectHook(int nfds, fd_set* r, fd_set* w, fd_set* x, const timeval* tv) {
    if (internal || !hasJobs() || (tv && (tv->tv_sec < 0 || tv->tv_usec < 0)))
        return realSelect(nfds, r, w, x, tv);
    // Keep the native timeout and avoid allocating for unrelated sockets.
    auto relevant = [](fd_set* set) {
        if (set) for (u_int i = 0; i < set->fd_count; ++i)
            if (status(set->fd_array[i])) return true;
        return false;
    };
    if (!relevant(r) && !relevant(w) && !relevant(x))
        return realSelect(nfds, r, w, x, tv);
    SetCopy read(r), write(w), except(x);
    if ((r && !read.active) || (w && !write.active) || (x && !except.active)) return fail(WSAENOBUFS);
    auto end = tv ? GetTickCount64() + tv->tv_sec * 1000ULL + (tv->tv_usec + 999ULL) / 1000 : ~0ULL;
    for (;;) {
        bool filtered = read.split(false);
        filtered |= write.split(false);
        filtered |= except.split(true);
        auto now = GetTickCount64();
        auto ms = now < end ? end - now : 0;
        bool failed = x && except.failed->fd_count;
        if (failed) ms = 0;
        if (filtered && ms > 5) ms = 5;
        timeval wait{long(ms / 1000), long(ms % 1000 * 1000)};
        int n = 0;
        if (!filtered || read.any() || write.any() || except.any()) {
            n = realSelect(nfds, read.active, write.active, except.active, filtered || tv ? &wait : nullptr);
            if (n < 0) return SOCKET_ERROR;
        } else if (ms) Sleep(DWORD(ms));
        if (n || failed || !filtered || GetTickCount64() >= end)
            return read.publish() + write.publish() + except.publish();
    }
}

int WSAAPI pollHook(WSAPOLLFD* fds, ULONG count, INT timeout) {
    if (internal || !hasJobs() || !fds || !count) return realPoll(fds, count, timeout);
    ULONG first = 0;
    while (first < count && !status(fds[first].fd)) ++first;
    if (first == count) return realPoll(fds, count, timeout);
    auto copy = new(std::nothrow) WSAPOLLFD[count];
    if (!copy) return fail(WSAENOBUFS);
    auto end = timeout < 0 ? ~0ULL : GetTickCount64() + timeout;
    int result = 0, error = 0;
    for (;;) {
        ULONG used = 0;
        for (ULONG i = 0; i < count; ++i) {
            int e = status(fds[i].fd);
            if (!e) {
                copy[used++] = fds[i];
                fds[i].revents = -1;
            } else {
                fds[i].revents = e == WSAEWOULDBLOCK ? 0 : POLLERR;
                if (fds[i].revents) ++result;
            }
        }
        auto now = GetTickCount64();
        int ms = timeout < 0 ? -1 : now < end ? int(end - now) : 0;
        if (used < count && (ms < 0 || ms > 5)) ms = 5;
        if (result) ms = 0;
        if (used) {
            int rc = realPoll(copy, used, ms);
            if (rc < 0) { error = WSAGetLastError(); break; }
            result += rc;
            ULONG k = 0;
            for (ULONG i = 0; i < count; ++i)
                if (fds[i].revents == -1) fds[i].revents = copy[k++].revents;
        } else if (ms) Sleep(ms);
        if (result || used == count || GetTickCount64() >= end) break;
    }
    delete[] copy;
    return error ? fail(error) : result;
}
}

static int shutdownHooks() {
    if (!initialized) return 0;
    releaseJobs(INVALID_SOCKET);
    releaseUdp(INVALID_SOCKET);
    forgetPort(INVALID_SOCKET);
    if (MH_Uninitialize() != MH_OK) return WSASYSCALLFAILURE;
    proxyAddress = {};
    initialized = false;
    return 0;
}

static int initialize(DWORD timeout_ms) {
    if (!timeout_ms) return WSAEINVAL;
    if (initialized) return WSAEALREADY;
    sockaddr_in proxy{};
    if (int e = readProxy(proxy)) return e;
    if (MH_Initialize() != MH_OK) return WSASYSCALLFAILURE;
    char debug[2];
    debugLog = S5_DEBUG_LOG || (GetEnvironmentVariableA("S5_DEBUG", debug, sizeof(debug)) == 1 &&
                                debug[0] == '1');
    proxyAddress = proxy;
    initialized = true;
    timeoutMs = timeout_ms;
    if (!install("connect", connectHook, realConnect) ||
        !install("WSAConnect", wsaConnectHook, realWSAConnect) ||
        !install("WSAIoctl", ioctlHook, realIoctl) ||
        !install("closesocket", closeHook, realClose) ||
        !install("select", selectHook, realSelect) ||
        !install("WSAPoll", pollHook, realPoll) ||
        !install("getsockopt", optionHook, realOption) ||
        !install("send", sendHook, realSend) ||
        !install("recv", recvHook, realRecv) ||
        !install("WSASend", wsaSendHook, realWSASend) ||
        !install("WSARecv", wsaRecvHook, realWSARecv) ||
        !installPort() || !installUdp() || MH_EnableHook(MH_ALL_HOOKS) != MH_OK) {
        shutdownHooks();
        return WSASYSCALLFAILURE;
    }
    return 0;
}

S5_API int s5_hooks_init(DWORD timeout_ms) {
    AcquireSRWLockExclusive(&lifecycle);
    int rc = initialize(timeout_ms);
    if (debugLog) {
        char ip[INET_ADDRSTRLEN] = "?";
        InetNtopA(AF_INET, &proxyAddress.sin_addr, ip, sizeof(ip));
        logLine("s5_hooks_init timeout=%lu proxy=%s:%d rc=%d", timeout_ms, ip,
                ntohs(proxyAddress.sin_port), rc);
    }
    ReleaseSRWLockExclusive(&lifecycle);
    return rc;
}

S5_API int s5_hooks_shutdown() {
    AcquireSRWLockExclusive(&lifecycle);
    int rc = shutdownHooks();
    ReleaseSRWLockExclusive(&lifecycle);
    return rc;
}
