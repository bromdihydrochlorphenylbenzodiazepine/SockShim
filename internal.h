#pragma once
#include "client.h"
#include <windows.h>
#include <MinHook.h>

int s5_route(in_addr addr, bool& direct);
extern sockaddr_in proxyAddress;
int readProxy(sockaddr_in& peer);
int s5_tunnel(SOCKET fd, const sockaddr_in& destination, bool connecting,
              ULONGLONG deadline, sockaddr_in* relay = nullptr);
extern DWORD timeoutMs;
extern decltype(&closesocket) realClose;
inline int fail(int error) {
    WSASetLastError(error);
    return SOCKET_ERROR;
}

template<class T>
bool install(const char* name, T hook, T& original) {
    return MH_CreateHookApi(L"ws2_32.dll", name, reinterpret_cast<void*>(hook),
                            reinterpret_cast<void**>(&original)) == MH_OK;
}
bool installUdp();
void releaseUdp(SOCKET fd); // INVALID_SOCKET releases all associations

#if !defined(_M_IX86) && !defined(_M_X64) && !defined(__i386__) && !defined(__x86_64__)
#error SockShim requires x86 or x64
#endif
