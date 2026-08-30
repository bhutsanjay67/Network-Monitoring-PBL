@echo off
title PBL Network Monitoring Tool
echo === PBL Network Monitoring Tool ===
echo Hostname: %COMPUTERNAME%
echo Date/Time: %DATE% %TIME%
echo.
python network_monitor.py --list-interfaces
echo.
pause
