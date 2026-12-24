#pragma once
#include <winsock2.h>
#ifdef S5_BUILD
#define S5_API extern "C" __declspec(dllexport)
#else
#define S5_API extern "C" __declspec(dllimport)
#endif

struct S5;
// Caller initializes Winsock. All ports are in host byte order.
S5_API int s5_begin(const char* ipv4, unsigned short port, DWORD timeout_ms, S5** out);
// Returns WSAEWOULDBLOCK until ready. Success transfers a nonblocking socket.
S5_API int s5_poll(S5* state, SOCKET* out);
// Always release the state, including after success.
S5_API void s5_free(S5* state);

// Call after WSAStartup, outside DllMain, with connection threads stopped.
// Stop socket users before shutdown. Nonblocking TCP uses select/WSAPoll
// and SO_ERROR. Bind IOCP after init or supply an event for ConnectEx.
S5_API int s5_hooks_init(DWORD timeout_ms);
S5_API int s5_hooks_shutdown();

