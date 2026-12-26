# Large R8 full-mode input: keep one entry point, let R8 shrink/optimise/obfuscate/merge the rest.
-keep class e1.App { public static void main(java.lang.String[]); }
-keep class org.jetbrains.kotlin.cli.jvm.K2JVMCompiler { public static void main(java.lang.String[]); }
-repackageclasses ''
-allowaccessmodification
-overloadaggressively
-dontwarn **
-ignorewarnings
