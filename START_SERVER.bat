@echo off
title KRYFS Grade Calculator - Server (keep this window open)
cd /d "%~dp0"
echo.
echo  Starting KRYFS Grade Calculator Server (Node.js)...
echo  Users / calculations DB : %~dp0data\kryfs.db
echo  Gemini key              : loaded from .env
echo  Local URL               : http://localhost:8999/
echo.
echo  KEEP THIS WINDOW OPEN. Closing it stops the server for all users.
echo.
node server.js
echo.
echo  Server stopped.
pause
