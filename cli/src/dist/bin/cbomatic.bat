@echo off
setlocal
set "APP_HOME=%~dp0.."
if exist "%APP_HOME%\runtime\bin\java.exe" (set "JAVA_EXE=%APP_HOME%\runtime\bin\java.exe") else if defined JAVA_HOME (set "JAVA_EXE=%JAVA_HOME%\bin\java.exe") else (set "JAVA_EXE=java.exe")
"%JAVA_EXE%" -Xmx512m --enable-native-access=ALL-UNNAMED "-Dcbomatic.home=%APP_HOME%" -cp "%APP_HOME%\lib\*" dev.cbomatic.cli.MainKt %*
exit /b %ERRORLEVEL%
