@echo off
echo Compilation de RedisLeakDetector...
cl.exe /EHsc /W4 /std:c++17 /Fe:RedisLeakDetector.exe RedisLeakDetector.cpp /link ws2_32.lib comctl32.lib user32.lib gdi32.lib
if %ERRORLEVEL% EQU 0 (
    echo Compilation reussie!
    echo Executable: RedisLeakDetector.exe
) else (
    echo Erreur de compilation.
)
pause
