package dev.cbomatic.analyzers.coverage

import dev.cbomatic.analyzers.coverage.CoverageTestSupport.apk
import dev.cbomatic.analyzers.coverage.CoverageTestSupport.run
import dev.cbomatic.analyzers.jvm.Javac
import dev.cbomatic.api.ArtifactView
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.CoverageSignal
import dev.cbomatic.api.EntryRef
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Limits
import dev.cbomatic.engine.coverage.CoverageCalculator
import dev.cbomatic.fixtures.android.DexBuilder
import dev.cbomatic.fixtures.android.FakeContext
import dev.cbomatic.fixtures.android.MapArtifactView
import java.io.IOException
import java.io.InputStream
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertTrue

/** C07: the class and method that load code at run time are named, and no common class loader is passed over. */
class LoaderSiteTest {
    private fun call(loader: String): String {
        val t = "Ldalvik/system/$loader;"
        return "new-instance v0, $t\ninvoke-direct {v0}, $t-><init>()V"
    }

    private fun method(name: String, body: String) = ".method public static $name()V\n.registers 4\n$body\nreturn-void\n.end method"

    private fun klass(name: String, vararg methods: String, superName: String = "Ljava/lang/Object;") =
        ".class public $name\n.super $superName\n" + methods.joinToString("\n")

    private fun loading(cls: String, vararg methods: Pair<String, String>) =
        klass(cls, *methods.map { (name, loader) -> method(name, call(loader)) }.toTypedArray())

    private fun scan(vararg dex: Pair<String, List<String>>) =
        run(apk(dex.associate { (name, classes) -> name to DexBuilder.dex(*classes.toTypedArray()) }), runDex = true)

    private fun CoverageLevel.asSignal(signals: List<CoverageSignal>) = signals.filter { it.affects == this && it.code == CoverageCalculator.DYNAMIC_LOAD }

    private fun loaderSignals(r: CoverageTestSupport.Run) =
        r.coverage.signals.filter { it.code == CoverageCalculator.DYNAMIC_LOAD || it.code == "DYNAMIC-LOAD-LIBRARY" }

    private val head = "the app can load more code while it runs; such code may be missing from this list. " +
        "Ask the vendor what is loaded. Found: "
    private val note = "a known library can load more code while the app runs (note only): "

    @Test
    fun `each loader is named with its class and method`() {
        val loaders = listOf("DexClassLoader", "InMemoryDexClassLoader", "PathClassLoader", "DelegateLastClassLoader", "BaseDexClassLoader")
        for (loader in loaders) {
            val r = scan("classes.dex" to listOf(loading("Lcom/bank/Load;", "go" to loader)))
            val s = loaderSignals(r).single()
            assertEquals("$head$loader in classes.dex: com.bank.Load.go", s.detail)
            assertEquals(CoverageLevel.REDUCED, s.affects, loader)
            assertEquals(listOf("classes.dex"), s.entries)
            assertEquals(CoverageLevel.REDUCED, r.coverage.level, loader)
        }
    }

    @Test
    fun `PathClassLoader and DelegateLastClassLoader never feed the protector or encrypted-code rules`() {
        val dex = DexBuilder.dex(loading("Lcom/bank/Load;", "a" to "PathClassLoader", "b" to "DelegateLastClassLoader"))
        val view = apk(mapOf("classes.dex" to dex, "assets/blob.bin" to CoverageTestSupport.random(70 * CoverageTestSupport.KIB)))
        val manifests = CoverageTestSupport.manifests("" to CoverageTestSupport.model(components = listOf(CoverageTestSupport.activity("com.bank.Gone"))))
        val r = run(view, manifests = manifests, runDex = true)
        val codes = r.coverage.signals.map { it.code }
        assertTrue(CoverageCalculator.HIGH_ENTROPY_ASSET in codes)
        assertTrue(CoverageCalculator.ENCRYPTED_CODE in codes, "a missing manifest class still counts: $codes")
        assertTrue(CoverageCalculator.PROTECTOR_GENERIC !in codes, codes.toString())
        assertTrue(r.evidence.dexLoaderEntries.isEmpty())

        val alone = run(view, runDex = true)
        val only = alone.coverage.signals.map { it.code }
        assertTrue(CoverageCalculator.ENCRYPTED_CODE !in only && CoverageCalculator.PROTECTOR_GENERIC !in only, only.toString())
    }

    @Test
    fun `inside a known library PathClassLoader is a note, DexClassLoader still lowers the level`() {
        val quiet = scan("classes.dex" to listOf(loading("Lokhttp3/Load;", "go" to "PathClassLoader", "last" to "DelegateLastClassLoader")))
        val s = loaderSignals(quiet).single()
        assertEquals("${note}PathClassLoader in classes.dex: okhttp3.Load.go; DelegateLastClassLoader in classes.dex: okhttp3.Load.last", s.detail)
        assertEquals(null, s.affects)
        assertEquals("DYNAMIC-LOAD-LIBRARY", s.code)
        assertEquals(CoverageLevel.FULL, quiet.coverage.level)

        val dexLoader = scan("classes.dex" to listOf(loading("Lokhttp3/Load;", "go" to "DexClassLoader")))
        assertEquals("${head}DexClassLoader in classes.dex: okhttp3.Load.go", CoverageLevel.REDUCED.asSignal(dexLoader.coverage.signals).single().detail)
    }

    /** A03d: only the `dynamite` package of Google Play services is a known library, and only for these three loaders. */
    @Test
    fun `the three loaders are a note in the dynamite package and nowhere else near it`() {
        val dynamite = "Lcom/google/android/gms/dynamite/Load;"
        for (loader in listOf("PathClassLoader", "DelegateLastClassLoader", "BaseDexClassLoader")) {
            val quiet = scan("classes.dex" to listOf(loading(dynamite, "go" to loader)))
            val s = loaderSignals(quiet).single()
            assertEquals("DYNAMIC-LOAD-LIBRARY", s.code, loader)
            assertEquals("$note$loader in classes.dex: com.google.android.gms.dynamite.Load.go", s.detail)
            assertEquals(CoverageLevel.FULL, quiet.coverage.level, loader)

            // Renamed by R8, or only a similar package name: we cannot prove whose class it is.
            for (other in listOf("La/b;", "Lcom/google/android/gms/dynamiteX/Load;")) {
                assertEquals(CoverageLevel.REDUCED, scan("classes.dex" to listOf(loading(other, "go" to loader))).coverage.level, "$loader $other")
            }
        }
        for (loader in listOf("DexClassLoader", "InMemoryDexClassLoader")) {
            assertEquals(CoverageLevel.REDUCED, scan("classes.dex" to listOf(loading(dynamite, "go" to loader))).coverage.level, loader)
        }
    }

    @Test
    fun `app sites lower the level and library sites stay a note`() {
        val r = scan("classes.dex" to listOf(loading("Lcom/bank/Load;", "go" to "PathClassLoader"), loading("Lokhttp3/Load;", "go" to "PathClassLoader")))
        assertEquals(
            listOf("${head}PathClassLoader in classes.dex: com.bank.Load.go" to CoverageLevel.REDUCED, "${note}PathClassLoader in classes.dex: okhttp3.Load.go" to null),
            loaderSignals(r).map { it.detail to it.affects }.sortedBy { it.second == null },
        )
    }

    @Test
    fun `a subclass that calls super is named by its constructor`() {
        val sub = klass(
            "Lcom/bank/MyLoader;",
            ".method public constructor <init>()V\n.registers 1\ninvoke-direct {p0}, Ldalvik/system/PathClassLoader;-><init>()V\nreturn-void\n.end method",
            superName = "Ldalvik/system/PathClassLoader;",
        )
        val r = scan("classes.dex" to listOf(sub))
        assertEquals("${head}PathClassLoader in classes.dex: com.bank.MyLoader.<init>", loaderSignals(r).single().detail)
    }

    @Test
    fun `a BaseDexClassLoader and its direct subclass are noted once and feed no protector rule`() {
        val sub = klass(
            "Lcom/bank/MyBase;",
            ".method public constructor <init>()V\n.registers 1\ninvoke-direct {p0}, Ldalvik/system/BaseDexClassLoader;-><init>()V\nreturn-void\n.end method",
            superName = "Ldalvik/system/BaseDexClassLoader;",
        )
        val user = klass("Lcom/bank/User;", method("go", "new-instance v0, Lcom/bank/MyBase;\ninvoke-direct {v0}, Lcom/bank/MyBase;-><init>()V"))
        val r = scan("classes.dex" to listOf(sub, user))
        assertEquals("${head}BaseDexClassLoader in classes.dex: com.bank.MyBase.<init>", loaderSignals(r).single().detail)
        assertTrue(r.evidence.dexLoaderEntries.isEmpty())
    }

    /** A03e: the outline's only caller is app code in another DEX file. */
    @Test
    fun `a loader in an outline with an app caller in another DEX counts as app code`() {
        val outline = "Lokio/X\$\$ExternalSyntheticApiModelOutline0;"
        val user = klass("Lcom/bank/User;", method("go", "invoke-static {}, $outline->m()V"))
        val r = scan("classes.dex" to listOf(klass(outline, method("m", call("PathClassLoader")))), "classes2.dex" to listOf(user))
        val s = loaderSignals(r).single()
        assertEquals(
            "${head}PathClassLoader in classes.dex: okio.X\$\$ExternalSyntheticApiModelOutline0.m; PathClassLoader in classes2.dex: com.bank.User.go",
            s.detail,
        )
        assertEquals(CoverageLevel.REDUCED, s.affects)
    }

    /** With a second DEX file, a library caller of an outline does not show that no app code calls it too. */
    @Test
    fun `an outlined loader with a library caller here and an app caller in another DEX counts as app code`() {
        val outline = "Lokio/X\$\$ExternalSyntheticApiModelOutline0;"
        val caller = "invoke-static {}, $outline->m()V"
        val first = listOf(klass(outline, method("m", call("PathClassLoader"))), klass("Lokhttp3/Load;", method("go", caller)))
        val r = scan("classes.dex" to first, "classes2.dex" to listOf(klass("Lcom/bank/User;", method("go", caller))))
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
        assertEquals(
            "${head}PathClassLoader in classes.dex: okhttp3.Load.go; PathClassLoader in classes2.dex: com.bank.User.go",
            loaderSignals(r).single().detail,
        )

        // With one DEX file every caller is seen, so the library's own call stays a note.
        assertEquals(CoverageLevel.FULL, scan("classes.dex" to first).coverage.level)
    }

    private val outline = "Lcom/bank/X\$\$ExternalSyntheticApiModelOutline0;"
    private val outlineName = "com.bank.X\$\$ExternalSyntheticApiModelOutline0.m"
    private val callOutline = "invoke-static {}, $outline->m()V"
    private val dynamiteCls = "Lcom/google/android/gms/dynamite/Load;"
    private val dynamiteName = "com.google.android.gms.dynamite.Load"

    private fun helper(loader: String = "DelegateLastClassLoader") = klass(outline, method("m", call(loader)))

    private fun caller(cls: String, vararg names: String) = klass(cls, *names.map { method(it, callOutline) }.toTypedArray())

    private fun assertReduced(r: CoverageTestSupport.Run, detail: String) {
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
        assertEquals("$head$detail", loaderSignals(r).single().detail)
    }

    private fun assertNoted(r: CoverageTestSupport.Run, detail: String) {
        assertEquals("$note$detail", loaderSignals(r).single().detail)
        assertEquals(CoverageLevel.FULL, r.coverage.level)
        assertEquals(0, r.evidence.loaderSitesNotListed + r.evidence.loaderNotesNotListed)
    }

    /** A03e: the callers of a helper are looked for in every DEX file of the app. */
    @Test
    fun `callers only in the dynamite package make an outlined loader a note, in either order`() {
        val there = listOf(caller(dynamiteCls, "go"))
        val here = listOf(helper(), caller(dynamiteCls.replace("Load;", "Near;"), "go"))
        val want = "DelegateLastClassLoader in classes.dex: com.google.android.gms.dynamite.Near.go; " +
            "DelegateLastClassLoader in classes2.dex: $dynamiteName.go"
        assertNoted(scan("classes.dex" to here, "classes2.dex" to there), want)
        assertNoted(scan("classes2.dex" to there, "classes.dex" to here), want)
        // The helper in the second file, its only caller in the first.
        assertNoted(scan("classes.dex" to there, "classes2.dex" to listOf(helper())), "DelegateLastClassLoader in classes.dex: $dynamiteName.go")
        // The only caller in the second file, in the library.
        assertNoted(scan("classes.dex" to listOf(helper()), "classes2.dex" to there), "DelegateLastClassLoader in classes2.dex: $dynamiteName.go")
    }

    @Test
    fun `DexClassLoader in a helper still lowers the level when every caller is in the library`() {
        val r = scan("classes.dex" to listOf(helper("DexClassLoader")), "classes2.dex" to listOf(caller(dynamiteCls, "go")))
        assertReduced(r, "DexClassLoader in classes2.dex: $dynamiteName.go")
    }

    @Test
    fun `one app caller in the second DEX keeps the level lowered and is named`() {
        val r = scan(
            "classes.dex" to listOf(helper(), caller(dynamiteCls, "go")),
            "classes2.dex" to listOf(caller("Lcom/bank/User;", "go")),
        )
        assertReduced(r, "DelegateLastClassLoader in classes.dex: $dynamiteName.go; DelegateLastClassLoader in classes2.dex: com.bank.User.go")
    }

    @Test
    fun `a helper without any caller in the app keeps the level lowered`() {
        val r = scan("classes.dex" to listOf(helper()), "classes2.dex" to listOf(loading("Lcom/bank/Other;")))
        assertReduced(r, "DelegateLastClassLoader in classes.dex: $outlineName")
    }

    @Test
    fun `a caller that is itself a helper without known callers keeps the level lowered`() {
        val second = "Lcom/google/android/gms/dynamite/Y\$\$ExternalSyntheticOutline0;"
        val r = scan("classes.dex" to listOf(helper()), "classes2.dex" to listOf(caller(second, "go"), caller(dynamiteCls, "go")))
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
    }

    @Test
    fun `a helper class defined in two DEX files keeps the level lowered`() {
        val r = scan("classes.dex" to listOf(helper()), "classes2.dex" to listOf(helper(), caller(dynamiteCls, "go")))
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
    }

    @Test
    fun `a DEX that is damaged, cut by a limit or outside the chain keeps the level lowered`() {
        val first = DexBuilder.dex(helper(), caller(dynamiteCls, "go"))
        val second = DexBuilder.dex(caller(dynamiteCls.replace("Load;", "Near;"), "go"))
        val big = DexBuilder.dex(many("Lcom/bank/Big;", 200))
        fun level(vararg files: Pair<String, ByteArray>, limits: Limits = FakeContext.DEFAULT_LIMITS) =
            run(apk(files.toMap()), runDex = true, limits = limits).coverage.signals
                .filter { it.code == CoverageCalculator.DYNAMIC_LOAD && it.detail.contains("DelegateLastClassLoader in") }

        assertTrue(level("classes.dex" to first, "classes2.dex" to second).isEmpty())
        assertEquals(1, level("classes.dex" to first, "classes2.dex" to second.copyOf(60)).size)
        assertTrue(big.size > first.size)
        assertEquals(1, level("classes.dex" to first, "classes2.dex" to big, limits = FakeContext.DEFAULT_LIMITS.copy(maxDexBytes = first.size.toLong())).size)
        assertEquals(1, level("classes.dex" to first, "assets/extra.dex" to second).size)
    }

    @Test
    fun `more outline calls than the cap keep the level lowered`() {
        val calls = klass("Lcom/google/android/gms/dynamite/Many;", *(1..10_001).map { method("m$it", callOutline) }.toTypedArray())
        val r = scan("classes.dex" to listOf(helper()), "classes2.dex" to listOf(calls))
        assertReduced(r, "DelegateLastClassLoader in classes.dex: $outlineName")
    }

    @Test
    fun `more than a thousand library callers keep the counts right`() {
        val calls = klass("Lcom/google/android/gms/dynamite/Many;", *(1..1002).map { method("m%04d".format(it), callOutline) }.toTypedArray())
        val r = scan("classes.dex" to listOf(helper()), "classes2.dex" to listOf(calls))
        assertEquals(CoverageLevel.FULL, r.coverage.level)
        assertEquals(1000, r.evidence.loaderSites.size)
        assertEquals(2, r.evidence.loaderNotesNotListed)
        assertTrue(loaderSignals(r).single().detail.endsWith("and 994 more"), loaderSignals(r).single().detail)
    }

    /** An R8-merged lambda class: `run` does [body] in the branch of class id 1. */
    private fun mergedLambda(cls: String, body: String): String {
        val id = "$cls->\$r8\$classId:I"
        return """
            .class public final $cls
            .super Ljava/lang/Object;
            .field public final synthetic ${'$'}r8${'$'}classId:I
            .method public synthetic constructor <init>(I)V
                .registers 2
                iput p1, p0, $id
                invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                return-void
            .end method
            .method public final run()V
                .registers 3
                iget v0, p0, $id
                packed-switch v0, :pswitch_data
                return-void
                :pswitch_0
                $body
                return-void
                :pswitch_data
                .packed-switch 0x1
                    :pswitch_0
                .end packed-switch
            .end method
        """
    }

    private val mergedCls = "Lcom/google/android/gms/dynamite/X\$\$ExternalSyntheticLambda0;"

    private fun createsMerged(cls: String) = klass(
        cls, method("go", "new-instance v0, $mergedCls\nconst/4 v1, 1\ninvoke-direct {v0, v1}, $mergedCls-><init>(I)V"),
    )

    /** The app code that creates the merged class can be in another DEX file: its package name proves nothing. */
    @Test
    fun `a merged class as caller of a helper keeps the level lowered`() {
        val r = scan("classes.dex" to listOf(helper(), mergedLambda(mergedCls, callOutline)), "classes2.dex" to listOf(createsMerged("Lcom/bank/User;")))
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
    }

    @Test
    fun `a loader in a merged class without a creator in its DEX keeps the level lowered`() {
        val first = listOf(mergedLambda(mergedCls, call("DelegateLastClassLoader")))
        val r = scan("classes.dex" to first, "classes2.dex" to listOf(createsMerged("Lcom/bank/User;")))
        assertEquals(CoverageLevel.REDUCED, r.coverage.level)
        // With one DEX file no other code can create it.
        assertEquals(CoverageLevel.FULL, scan("classes.dex" to first).coverage.level)
    }

    /** A file that could not be read can be code that calls the helper. */
    @Test
    fun `a file that cannot be read keeps an outlined loader lowering`() {
        val view = apk(
            mapOf(
                "classes.dex" to DexBuilder.dex(helper()), "classes2.dex" to DexBuilder.dex(caller(dynamiteCls, "go")),
                "assets/bad" to ByteArray(16),
            ),
        )
        val broken = object : ArtifactView by view {
            override fun open(e: EntryRef): InputStream = if (e.path == "assets/bad") throw IOException("corrupt") else view.open(e)
        }
        val r = run(broken, runDex = true)
        assertEquals(1, r.coverage.signals.count { it.code == CoverageCalculator.DYNAMIC_LOAD }, r.coverage.signals.toString())
    }

    @Test
    fun `two DEX files are listed, a method that calls twice once`() {
        val twice = klass("Lcom/bank/Two;", method("go", call("DexClassLoader") + "\n" + call("DexClassLoader")))
        val r = scan("classes.dex" to listOf(loading("Lcom/bank/One;", "go" to "PathClassLoader")), "classes2.dex" to listOf(twice))
        val s = loaderSignals(r).single()
        assertEquals("${head}DexClassLoader in classes2.dex: com.bank.Two.go; PathClassLoader in classes.dex: com.bank.One.go", s.detail)
        assertEquals(listOf("classes.dex", "classes2.dex"), s.entries)
    }

    private fun many(cls: String, count: Int) =
        klass(cls, *(1..count).map { method("m%04d".format(it), call("PathClassLoader")) }.toTypedArray())

    @Test
    fun `at most ten names, then the rest as a number`() {
        val r = scan("classes.dex" to listOf(many("Lcom/bank/L;", 12)))
        val names = (1..10).joinToString(", ") { "com.bank.L.m%04d".format(it) }
        assertEquals("${head}PathClassLoader in classes.dex: $names and 2 more", loaderSignals(r).single().detail)
    }

    @Test
    fun `more than a thousand sites keep the full count and never hide the app's own`() {
        // 1,000 library sites sort before the one app site; the list is cut at 1,000.
        val r = scan("classes.dex" to listOf(many("Lokhttp3/L;", 1000), loading("Lzz/App;", "go" to "PathClassLoader")))
        val (reduced, quiet) = loaderSignals(r).partition { it.affects == CoverageLevel.REDUCED }
        assertEquals("${head}PathClassLoader in classes.dex: zz.App.go", reduced.single().detail)
        assertTrue(quiet.single().detail.endsWith("okhttp3.L.m0010 and 990 more"), quiet.single().detail)

        val app = scan("classes.dex" to listOf(many("Lcom/bank/L;", 1002)))
        assertTrue(loaderSignals(app).single().detail.endsWith("com.bank.L.m0010 and 992 more"), loaderSignals(app).single().detail)
    }

    @Test
    fun `long names never push the number past the cap of a detail`() {
        val pad = "p".repeat(300)
        val r = scan("classes.dex" to listOf(many("Lcom/bank/$pad;", 12)))
        val d = loaderSignals(r).single().detail
        assertTrue(d.length <= 512, "${d.length}")
        assertTrue("m0001" in d && Regex(" and [0-9]+ more$").containsMatchIn(d), d)
    }

    /** R8 merges two lambdas; only the class id says which creator loads the code. */
    @Test
    fun `a merged lambda is named by the method that creates it`() {
        val lambda = "Lcom/bank/A\$\$ExternalSyntheticLambda0;"
        val id = "$lambda->\$r8\$classId:I"
        val merged = """
            .class public final $lambda
            .super Ljava/lang/Object;
            .implements Ljava/lang/Runnable;
            .field public final synthetic ${'$'}r8${'$'}classId:I
            .method public synthetic constructor <init>(I)V
                .registers 2
                iput p1, p0, $id
                invoke-direct {p0}, Ljava/lang/Object;-><init>()V
                return-void
            .end method
            .method public final run()V
                .registers 3
                iget v0, p0, $id
                packed-switch v0, :pswitch_data
                return-void
                :pswitch_0
                ${call("DexClassLoader")}
                return-void
                :pswitch_data
                .packed-switch 0x1
                    :pswitch_0
                .end packed-switch
            .end method
        """
        fun make(name: String, classId: Int) = method(name, "new-instance v0, $lambda\nconst/4 v1, $classId\ninvoke-direct {v0, v1}, $lambda-><init>(I)V")
        val screen = klass("Lcom/bank/Screen;", make("other", 0), make("open", 1))
        val r = scan("classes.dex" to listOf(merged, screen))
        assertEquals("${head}DexClassLoader in classes.dex: com.bank.Screen.open", loaderSignals(r).single().detail)
    }

    @Test
    fun `an AAR names the loading method of its classes`() {
        val classes = Javac.compile(
            mapOf(
                "dalvik/system/PathClassLoader" to "package dalvik.system; public class PathClassLoader extends ClassLoader { public PathClassLoader(String p, ClassLoader c) {} }",
                "com/sdk/Plugins" to "package com.sdk; public class Plugins { public Object load(String p) { return new dalvik.system.PathClassLoader(p, null); } }",
            ),
        ).filterKeys { it.startsWith("com/") }
        val r = run(MapArtifactView(InputKind.AAR, mapOf("" to emptyMap(), "classes.jar" to classes)), manifests = null, runDex = true)
        val s = loaderSignals(r).single()
        assertEquals(head.replace("the app", "the library") + "PathClassLoader in classes.jar: com.sdk.Plugins.load", s.detail)
        assertEquals(CoverageLevel.REDUCED, s.affects)
    }
}
