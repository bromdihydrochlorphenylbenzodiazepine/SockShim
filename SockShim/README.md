# SockShim

*minimal SOCKS5 shim for Winsock.*

[![License: GPL-3.0-only](https://img.shields.io/badge/License-GPL--3.0--only-blue.svg)](https://www.gnu.org/licenses/gpl-3.0.html)

A lightweight Windows x86/x64 DLL that routes Winsock TCP and IPv4 UDP traffic through a local SOCKS5 proxy (**no authentication**). Built with C++17 and bundled MinHook — no drivers, no TUN adapter, no external runtime dependencies.

## Usage

Works in two ways:

- **Drop-in (`version.dll`):** place the compiled `version.dll` beside the target executable. Hooks initialize automatically on load and forward standard `version.dll` exports to the system library.
- **Explicit API:** link the import library and `ws2_32`, include `client.h`, and call `s5_hooks_init(timeout_ms)` / `s5_hooks_shutdown()` around your networking code (or use `s5_begin` / `s5_poll` / `s5_free` for standalone nonblocking TCP).

| API | Supported behavior |
| --- | --- |
| `connect`, `WSAConnect` | Blocking and nonblocking IPv4 TCP |
| `ConnectEx` | Initial data, event completion and IOCP |
| Dual-stack TCP | IPv4-mapped IPv6 (`::ffff:x.x.x.x`) |
| IPv4 UDP | `UDP ASSOCIATE` for unconnected sockets (`sendto`, `recvfrom`, sync `WSASendTo`/`WSARecvFrom`) |

## Configuration

| Variable | Default | Notes |
| --- | --- | --- |
| `S5_PROXY_HOST` | `127.0.0.1` | Numeric IPv4 address |
| `S5_PROXY_PORT` | `2080` | TCP port `1–65535` |
| `S5_DEBUG` | off | Set `S5_DEBUG=1` to log to `%TEMP%\s5_debug.log` |

Override defaults at build time via `-DS5_PROXY_HOST=...`, `-DS5_PROXY_PORT=...`, `-DS5_DEBUG_LOG=ON`, or in the environment before launch:

```powershell
$env:S5_PROXY_HOST = '127.0.0.3'
$env:S5_PROXY_PORT = '1080'
.\my-app.exe
```

## Notes

- Loopback, private IPv4 ranges, link-local addresses, directly connected routes and the proxy endpoint itself bypass the proxy.
- Native IPv6 and DNS stay direct. Connected UDP (`send`/`recv`) and overlapped/fragmented UDP are not proxied.
- `ConnectEx` falls back to direct if called without an event and without a known IOCP binding (e.g. sockets bound before hook initialization, such as some `WININET.dll` calls).
- A failed SOCKS5 handshake never retries directly.

## Build

CMake 3.20+. Match the DLL architecture (`x64` or `x86`) to the target executable.

### Zig and Ninja

```powershell
.\build-zig.ps1 -Arch x64
.\build-zig.ps1 -Arch x86 -ProxyHost 127.0.0.1 -Port 2080
```

Output goes to `build/x64` or `build/x86`.

### MSVC

```powershell
cmake -S . -B build/msvc64 -G "Visual Studio 17 2022" -A x64
cmake --build build/msvc64 --config Release
cmake -S . -B build/msvc32 -G "Visual Studio 17 2022" -A Win32
cmake --build build/msvc32 --config Release
```

Python 3 (matching architecture) is only needed for tests.

## License

This project is licensed under the **GNU General Public License v3.0 only**.

See [LICENSE](LICENSE) for the full license text. Bundled MinHook retains its [license notices](third_party/minhook/LICENSE.txt).