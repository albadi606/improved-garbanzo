@echo off
rem Build implant.dll with MSVC. Run from an "x64 Native Tools Command Prompt"
rem (or any shell where cl.exe is on PATH). Output: implant.dll next to this file.
where cl >nul 2>nul || (echo [!] cl.exe not found - run from a VS Developer / x64 Native Tools prompt & exit /b 1)
cl /nologo /O2 /W3 /LD /DNDEBUG implant.c /Fe:implant.dll /link /DEF:exports.def winhttp.lib user32.lib gdi32.lib advapi32.lib
if %errorlevel%==0 (echo [ok] built implant.dll) else (exit /b 1)
