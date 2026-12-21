`WinDivert.lib` here is an MSVC-format import library for the official WinDivert 2.2.2 x64
`WinDivert.dll` (third_party/windivert). The official `.lib` is MinGW-style and cannot be
delay-loaded by link.exe, so this one is generated from the DLL's export list:

    lib /nologo /def:WinDivert.def /machine:x64 /out:WinDivert.lib

`WinDivert.def` lists the 30 exports of the DLL (from `dumpbin /exports WinDivert.dll`).
