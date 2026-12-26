# zoo-media -> FULL

An ordinary app with 20 MiB of media and no protector (DESIGN §10 #4). The build generates 40 WebP, 4 MP4 and 2 TFLite
files: real headers, then random content, so they look encrypted to an entropy check. They cannot be played or loaded.

- Each random block repeats ten times and the names have no extension, so the APK compresses them to about 2 MB (A.11
  allows 6 MB per file).
- `dependenciesInfo.includeInApk` is on: the signing block holds the dependency-info block of §10 #5. AGP encrypts it
  with a new random key each time, so **this APK differs in every build**.
