param(
    [ValidateSet('x64','x86')][string]$Arch = 'x64',
    [string]$BuildDir = "build/$Arch",
    [string]$ProxyHost = '127.0.0.1',
    [ValidateRange(1,65535)][int]$Port = 2080,
    [switch]$DebugLog,
    [switch]$Test,
    [switch]$TestFallback,
    [string]$Python
)
$ErrorActionPreference = 'Stop'
Push-Location $PSScriptRoot
$oldGlobal = $env:ZIG_GLOBAL_CACHE_DIR
$oldLocal = $env:ZIG_LOCAL_CACHE_DIR
try {
    $tools = Join-Path $PSScriptRoot 'build/tools'
    function Resolve-BuildTool($relative, $name) {
        if (Test-Path "$tools/$relative") { return (Resolve-Path "$tools/$relative").Path }
        return (Get-Command $name -CommandType Application).Source
    }
    $zig = (Resolve-BuildTool 'ziglang/zig.exe' zig.exe).Replace('\','/')
    $ninja = Resolve-BuildTool 'bin/ninja.exe' ninja.exe
    $cmake = Resolve-BuildTool 'cmake/data/bin/cmake.exe' cmake.exe
    $env:ZIG_GLOBAL_CACHE_DIR = "$PSScriptRoot/build/cache"
    $env:ZIG_LOCAL_CACHE_DIR = "$PSScriptRoot/build/local"
    $cpu, $size = if ($Arch -eq 'x86') { 'x86', 4 } else { 'x86_64', 8 }
    $target = "$cpu-windows-gnu"
    $extra = @()
    if ($Test) {
        if (!$Python) { $Python = (Get-Command python.exe).Source }
        $width = & $Python -c "import struct; print(struct.calcsize('P'))"
        if ($width -ne "$size") { throw "Specify -Python with a $Arch interpreter" }
        $extra += "-DPython3_EXECUTABLE=$((Get-Command $Python).Source)"
    }
    & $cmake -S . -B $BuildDir -G Ninja "-DCMAKE_MAKE_PROGRAM=$ninja" `
        "-DCMAKE_C_COMPILER=$zig;cc" "-DCMAKE_CXX_COMPILER=$zig;c++" `
        "-DCMAKE_C_FLAGS=-target $target" "-DCMAKE_CXX_FLAGS=-target $target" `
        "-DCMAKE_SIZEOF_VOID_P=$size" "-DCMAKE_BUILD_TYPE=Release" `
        "-DS5_PROXY_HOST=$ProxyHost" "-DS5_PROXY_PORT=$Port" `
        "-DS5_DEBUG_LOG=$DebugLog" "-DS5_TEST_FALLBACK=$TestFallback" @extra
    if ($LASTEXITCODE) { throw 'CMake configuration failed' }
    & $cmake --build $BuildDir
    if ($LASTEXITCODE) { throw 'Build failed' }
    if ($Test) {
        & (Join-Path (Split-Path $cmake) 'ctest.exe') --test-dir $BuildDir --output-on-failure --no-tests=error
        if ($LASTEXITCODE) { throw 'Tests failed' }
    }
} finally {
    $env:ZIG_GLOBAL_CACHE_DIR = $oldGlobal
    $env:ZIG_LOCAL_CACHE_DIR = $oldLocal
    Pop-Location
}
