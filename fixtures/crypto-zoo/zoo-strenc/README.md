# zoo-strenc -> REDUCED

The Java cases of `../zoo-java` with string encryption by the StringFog Gradle plugin (5.2.0, Apache-2.0) and the R8
options `-repackageclasses -allowaccessmodification` (DESIGN §10 #4 a, Appendix I #31).

- Only `build.gradle.kts` of this module loads StringFog; CBOMatic itself never uses it.
- StringFog finds the Android plugin only with `android.newDsl=false` (`../gradle.properties`). AGP 10 removes that
  switch. If no newer StringFog release works then, use the fallback of Appendix I #31.
- The key of each string is derived from the string, not random, so every build gives the same bytes.
- R8 removes the trust-all and hostname classes (cases 045 and 047), as it does in `zoo-java-r8.apk`.
