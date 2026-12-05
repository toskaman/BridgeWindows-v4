@echo off
setlocal
cd /d "%~dp0\.."
set GCC64=%USERPROFILE%\scoop\apps\gcc\current\bin\gcc.exe
set GCC32=%USERPROFILE%\scoop\apps\mingw-winlibs\current\bin\gcc.exe
if not exist tests\out mkdir tests\out
"%GCC64%" -std=c99 -O2 -c third_party\monocypher\monocypher.c -o tests\out\mc64.o || exit /b 1
"%GCC64%" -std=c99 -O2 -Wall -Wextra -Werror -Ithird_party\monocypher -Itests tests\test_sealed_v5.c sealed_v5.c tests\out\mc64.o -o tests\out\test_sealed_v5_x64.exe || exit /b 1
tests\out\test_sealed_v5_x64.exe || exit /b 1
"%GCC32%" -std=c99 -O2 -march=i686 -c third_party\monocypher\monocypher.c -o tests\out\mc32.o || exit /b 1
"%GCC32%" -std=c99 -O2 -march=i686 -Wall -Wextra -Werror -Ithird_party\monocypher -Itests tests\test_sealed_v5.c sealed_v5.c tests\out\mc32.o -o tests\out\test_sealed_v5_x86.exe || exit /b 1
tests\out\test_sealed_v5_x86.exe || exit /b 1
echo SEALED_V5_C_OK
