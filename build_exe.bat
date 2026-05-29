@echo off
echo ============================================
echo   IDSNETWORK - Build PC Executable
echo ============================================

:: Install PyInstaller kalau belum ada
pip install pyinstaller --quiet

:: Hapus build lama
if exist dist rmdir /s /q dist
if exist build rmdir /s /q build

echo.
echo [1/2] Building .exe...
pyinstaller --noconfirm IDSNETWORK.spec

echo.
echo [2/2] Copy model ke dist...
xcopy /E /I /Y model dist\IDSNETWORK\model

echo.
echo ============================================
echo   SELESAI! File ada di: dist\IDSNETWORK\
echo   Jalankan: dist\IDSNETWORK\IDSNETWORK.exe
echo ============================================
pause