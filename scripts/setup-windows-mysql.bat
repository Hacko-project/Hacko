@echo off
setlocal EnableDelayedExpansion
title Hacko setup with MySQL
rem Hacko Windows setup: MySQL database plus the Node server.
rem Passwords are typed on this PC only. Nothing is sent anywhere.
rem The MySQL root password is used once to create the hacko
rem database and user, and is not saved. The hacko database
rem password and the encryption key are saved in .env next to
rem server.js. Keep .env private, use the same one every time,
rem and back it up somewhere off this PC.
rem Sign up first when Hacko opens, the first account is the
rem owner, then turn on invite only in Settings. If Windows
rem Firewall asks, allow Node through it, calls need it.

echo Hacko setup with MySQL
echo.

rem ---- Node ----
where node >nul 2>nul
if errorlevel 1 (
  echo Node.js was not found. Install Node 18 or newer from nodejs.org
  echo then run this file again.
  pause
  exit /b 1
)
for /f "delims=" %%V in ('node -v') do set "NODE_VERSION=%%V"
echo Node found: !NODE_VERSION!
for /f "tokens=1 delims=v." %%M in ("!NODE_VERSION!") do set "NODE_MAJOR=%%M"
if not defined NODE_MAJOR set "NODE_MAJOR=0"
if !NODE_MAJOR! LSS 18 (
  echo Node !NODE_VERSION! is too old for Hacko.
  echo Install Node 18 or newer from nodejs.org, then run this
  echo file again. Nothing was changed.
  pause
  exit /b 1
)

rem ---- Refuse to run over an already running Hacko ----
rem Checked first, before any update, password change or .env
rem rewrite. A second server cannot use port 3000, and the browser
rem would quietly talk to the old one.
powershell -NoProfile -Command "if (Get-NetTCPConnection -LocalPort 3000 -State Listen -ErrorAction SilentlyContinue) { exit 1 } else { exit 0 }"
if errorlevel 1 (
  echo.
  echo Hacko is already running on port 3000.
  echo Close the old Hacko window first ^(Ctrl+C in that window^),
  echo then run this file again. Nothing was changed or started.
  pause
  exit /b 1
)
echo.

rem ---- Find mysql.exe by full path, PATH is only a fallback ----
set "MYSQL_EXE="
for /d %%D in ("C:\Program Files\MySQL\MySQL Server *") do (
  if exist "%%D\bin\mysql.exe" set "MYSQL_EXE=%%D\bin\mysql.exe"
)
for /d %%D in ("C:\Program Files (x86)\MySQL\MySQL Server *") do (
  if exist "%%D\bin\mysql.exe" set "MYSQL_EXE=%%D\bin\mysql.exe"
)
for /d %%D in ("C:\Program Files\MariaDB *") do (
  if exist "%%D\bin\mysql.exe" set "MYSQL_EXE=%%D\bin\mysql.exe"
  if exist "%%D\bin\mariadb.exe" set "MYSQL_EXE=%%D\bin\mariadb.exe"
)
if not defined MYSQL_EXE (
  for /f "delims=" %%P in ('where mysql 2^>nul') do (
    if not defined MYSQL_EXE set "MYSQL_EXE=%%P"
  )
)
if not defined MYSQL_EXE (
  echo MySQL was not found on this PC.
  echo Install MySQL Server or MariaDB first, make sure the MySQL
  echo service is running, then run this file again.
  pause
  exit /b 1
)
echo MySQL found: !MYSQL_EXE!
echo.

rem ---- Work out where Hacko lives: clone or pull ----
set "SCRIPT_DIR=%~dp0"
set "REPO_DIR="
if exist "%SCRIPT_DIR%..\server.js" (
  for %%I in ("%SCRIPT_DIR%..") do set "REPO_DIR=%%~fI"
)
if not defined REPO_DIR (
  if exist "%CD%\server.js" set "REPO_DIR=%CD%"
)
if not defined REPO_DIR (
  where git >nul 2>nul
  if errorlevel 1 (
    echo Git was not found and Hacko is not in this folder.
    echo Install Git from git-scm.com, or download Hacko as a zip
    echo from GitHub, unzip it, and run this file from its scripts
    echo folder.
    pause
    exit /b 1
  )
  set "REPO_DIR=%USERPROFILE%\Hacko"
  if exist "!REPO_DIR!\server.js" (
    echo Updating Hacko in !REPO_DIR!
    git -C "!REPO_DIR!" pull
  ) else (
    echo Downloading Hacko to !REPO_DIR!
    git clone https://github.com/Hacko-project/Hacko.git "!REPO_DIR!"
  )
  if errorlevel 1 (
    echo Download failed. Check your internet and try again.
    pause
    exit /b 1
  )
) else (
  if exist "!REPO_DIR!\.git" (
    where git >nul 2>nul
    if not errorlevel 1 (
      echo Updating Hacko in !REPO_DIR!
      git -C "!REPO_DIR!" pull
      if errorlevel 1 (
        echo Update failed. Hacko was not updated, so it was not started.
        echo Check your internet, then run this file again.
        pause
        exit /b 1
      )
    )
  )
)
echo Hacko folder: !REPO_DIR!
echo.

rem ---- Keep the existing encryption key and password if .env exists ----
set "ENV_FILE=!REPO_DIR!\.env"
set "EXISTING_KEY="
set "EXISTING_PW="
if exist "!ENV_FILE!" (
  for /f "usebackq tokens=1,* delims==" %%A in ("!ENV_FILE!") do (
    if "%%A"=="HACKO_ENCRYPTION_KEY" set "EXISTING_KEY=%%B"
    if "%%A"=="HACKO_MYSQL_PASSWORD" set "EXISTING_PW=%%B"
  )
)

rem ---- Keep any other .env lines on a rerun ----
rem Lines this file does not manage, like TURN_PUBLIC_IP or
rem HACKO_INVITE_ONLY, are saved now and put back after the new
rem .env is written, so a rerun never drops them.
set "PRESERVE_FILE=%TEMP%\hacko-env-keep-%RANDOM%%RANDOM%.txt"
if exist "!PRESERVE_FILE!" del "!PRESERVE_FILE!" >nul 2>nul
if exist "!ENV_FILE!" (
  findstr /v /b /c:"HACKO_DB=" /c:"HACKO_MYSQL_HOST=" /c:"HACKO_MYSQL_PORT=" /c:"HACKO_MYSQL_USER=" /c:"HACKO_MYSQL_PASSWORD=" /c:"HACKO_MYSQL_DATABASE=" /c:"HACKO_ENCRYPTION_KEY=" /c:"PORT=" /c:"HOST=" /c:"# Hacko config" /c:"# Never share" "!ENV_FILE!" > "!PRESERVE_FILE!"
)

rem ---- Passwords, typed locally, hidden while typing ----
echo Type your MySQL root password. It is only used to create the
echo hacko database and user, and it is not saved anywhere.
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "$s = Read-Host 'MySQL root password' -AsSecureString; $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); if ($b -eq [IntPtr]::Zero) { '' } else { [Runtime.InteropServices.Marshal]::PtrToStringAuto($b) }"`) do set "ROOT_PW=%%P"
echo.
echo Pick a password for the hacko database user.
echo Leave it blank to keep the one in .env, or generate one.
for /f "usebackq delims=" %%P in (`powershell -NoProfile -Command "$s = Read-Host 'Hacko database password (blank is ok)' -AsSecureString; $b = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($s); if ($b -eq [IntPtr]::Zero) { '' } else { [Runtime.InteropServices.Marshal]::PtrToStringAuto($b) }"`) do set "HACKO_PW=%%P"
if not defined HACKO_PW set "HACKO_PW=!EXISTING_PW!"
if not defined HACKO_PW (
  for /f "delims=" %%P in ('node -e "console.log(require('crypto').randomBytes(18).toString('hex'))"') do set "HACKO_PW=%%P"
  echo A database password was generated and saved in .env.
)

rem Escape the password for a SQL string literal.
set "SQL_PW=!HACKO_PW:\=\\!"
set "SQL_PW=!SQL_PW:'=''!"

rem ---- Create the database and user ----
set "SQL_FILE=%TEMP%\hacko-setup-%RANDOM%.sql"
> "!SQL_FILE!" echo CREATE DATABASE IF NOT EXISTS hacko CHARACTER SET utf8mb4 COLLATE utf8mb4_bin;
>> "!SQL_FILE!" echo CREATE USER IF NOT EXISTS 'hacko'@'127.0.0.1' IDENTIFIED BY '!SQL_PW!';
>> "!SQL_FILE!" echo ALTER USER 'hacko'@'127.0.0.1' IDENTIFIED BY '!SQL_PW!';
>> "!SQL_FILE!" echo GRANT ALL PRIVILEGES ON hacko.* TO 'hacko'@'127.0.0.1';
>> "!SQL_FILE!" echo CREATE USER IF NOT EXISTS 'hacko'@'localhost' IDENTIFIED BY '!SQL_PW!';
>> "!SQL_FILE!" echo ALTER USER 'hacko'@'localhost' IDENTIFIED BY '!SQL_PW!';
>> "!SQL_FILE!" echo GRANT ALL PRIVILEGES ON hacko.* TO 'hacko'@'localhost';
>> "!SQL_FILE!" echo FLUSH PRIVILEGES;

set "MYSQL_PWD=!ROOT_PW!"
"!MYSQL_EXE!" -h 127.0.0.1 -P 3306 -u root < "!SQL_FILE!"
set "MYSQL_RESULT=!ERRORLEVEL!"
set "MYSQL_PWD="
set "ROOT_PW="
del "!SQL_FILE!" >nul 2>nul
if not "!MYSQL_RESULT!"=="0" (
  if exist "!PRESERVE_FILE!" del "!PRESERVE_FILE!" >nul 2>nul
  echo.
  echo MySQL setup failed. Check the root password is right and the
  echo MySQL service is running, then run this file again.
  pause
  exit /b 1
)
echo Database hacko and user hacko are ready.
echo.

rem ---- Encryption key: keep the old one, never replace it ----
set "ENC_KEY=!EXISTING_KEY!"
if not defined ENC_KEY (
  for /f "delims=" %%K in ('node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"') do set "ENC_KEY=%%K"
  echo A new encryption key was generated and saved in .env.
  echo Back up .env. Losing the key loses the encrypted data.
) else (
  echo Keeping the encryption key already in .env.
)

rem ---- Write .env ----
> "!ENV_FILE!" echo # Hacko config. Holds passwords and the encryption key.
>> "!ENV_FILE!" echo # Never share or commit this file. Use the same one every restart.
>> "!ENV_FILE!" echo HACKO_DB=mysql
>> "!ENV_FILE!" echo HACKO_MYSQL_HOST=127.0.0.1
>> "!ENV_FILE!" echo HACKO_MYSQL_PORT=3306
>> "!ENV_FILE!" echo HACKO_MYSQL_USER=hacko
>> "!ENV_FILE!" echo HACKO_MYSQL_PASSWORD=!HACKO_PW!
>> "!ENV_FILE!" echo HACKO_MYSQL_DATABASE=hacko
>> "!ENV_FILE!" echo HACKO_ENCRYPTION_KEY=!ENC_KEY!
>> "!ENV_FILE!" echo PORT=3000
>> "!ENV_FILE!" echo HOST=127.0.0.1
if exist "!PRESERVE_FILE!" (
  type "!PRESERVE_FILE!" >> "!ENV_FILE!"
  del "!PRESERVE_FILE!" >nul 2>nul
)
echo Wrote !ENV_FILE!
echo Back up .env somewhere off this PC. Losing the encryption
echo key in it loses the encrypted data.
echo.

rem ---- Start Hacko, wait for it to answer, then open it ----
echo Starting Hacko. Keep this window open while you use it.
echo Press Ctrl+C in this window to stop Hacko.
echo.
echo Sign up first at http://localhost:3000, the first account
echo is the owner. Then turn on invite only in Settings, Admin,
echo Workspace, so strangers cannot sign up.
echo If you already have an account, log in as the owner. The
echo SQL viewer at http://localhost:3000/sql is owner only.
echo If Windows Firewall asks, allow Node through it. Calls
echo will not connect if Node is blocked.
echo.
rem Poll localhost:3000 until Hacko answers, then open the tabs.
rem If it never answers, say so plainly and open nothing.
start /b powershell -NoProfile -Command "$ok = $false; for ($i = 0; $i -lt 30; $i++) { try { Invoke-WebRequest -UseBasicParsing -TimeoutSec 1 http://localhost:3000/ | Out-Null; $ok = $true; break } catch { if ($_.Exception.Response) { $ok = $true; break } }; Start-Sleep -Seconds 1 }; if ($ok) { Start-Process 'http://localhost:3000'; Start-Process 'http://localhost:3000/sql' } else { Write-Host 'Hacko did not answer on http://localhost:3000 after about a minute, so no browser tabs were opened. Check the errors above, then press Ctrl+C, close this window and run this file again.' }"
cd /d "!REPO_DIR!"
node server.js
echo.
echo Hacko stopped.
pause
endlocal
