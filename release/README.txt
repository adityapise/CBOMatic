CBOMatic
========

CBOMatic reads an Android app (APK, .apks or AAB) and writes an inventory of the cryptography it finds: a CycloneDX
CBOM, CSV files and reports. It works offline: no network access, no telemetry, no update check.

Start it
--------
Windows (PowerShell):   .\bin\cbomatic.bat scan app.apk
Linux:                  ./bin/cbomatic scan app.apk

On Windows, unzip into a folder whose path has at most 190 characters; Java cannot start from longer paths.

The windows-x64 and linux-x64 zips contain their own Java runtime (folder runtime); no Java installation is needed.
The jvm zip has no runtime: it needs Java 17 or newer, from JAVA_HOME or from the PATH.

The results go to the folder cbomatic-out in the current folder. Open READ-ME-FIRST.txt there first: it says which
files to send, which files to keep, and what the scan could not see.

More commands:   cbomatic --help      cbomatic scan --help      cbomatic version

Files in this folder
--------------------
bin                       the launchers
lib                       CBOMatic and its libraries (one jar each)
runtime                   the Java runtime (not in the jvm zip)
examples                  an example supplement file for facts an APK cannot show
sbom                      the software bill of materials of CBOMatic itself: the jars in lib, not the Java runtime
LICENSE                   Apache License 2.0
NOTICE                    copyright and sources of included files
THIRD-PARTY-NOTICES.txt   licences of the libraries, data and runtime
