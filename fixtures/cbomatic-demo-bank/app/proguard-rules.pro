# Demo bank: keep rules only for library reflection (Retrofit service interface; SQLCipher JNI). No keep rule for app
# crypto code: R8 may rename and inline it, like a real release build.
-keep,allowobfuscation interface dev.droidcbom.demobank.BankApi
-keep class net.zetetic.database.** { *; }
-dontwarn org.conscrypt.**
-dontwarn org.bouncycastle.**
-dontwarn org.openjsse.**
