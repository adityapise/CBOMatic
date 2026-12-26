package dev.cbomatic.cli.zoo

import dev.cbomatic.api.ArtefactProvenance
import dev.cbomatic.api.Asset
import dev.cbomatic.api.Component
import dev.cbomatic.api.ComponentNote
import dev.cbomatic.api.Coverage
import dev.cbomatic.api.CoverageLevel
import dev.cbomatic.api.InputKind
import dev.cbomatic.api.Inventory
import dev.cbomatic.api.ModelOrder
import dev.cbomatic.api.ModelOrder.sortedDistinct
import dev.cbomatic.api.PackRef
import dev.cbomatic.api.Platform
import dev.cbomatic.api.RunInfo
import dev.cbomatic.api.ScanSubject
import dev.cbomatic.api.ToolInfo
import java.time.LocalDate

/** Hand-built [Inventory] objects for the zoo checker (test code only). */
internal object ZooInventories {
    private val DAY: LocalDate = LocalDate.of(2027, 4, 16)
    private const val ZERO_SHA = "0000000000000000000000000000000000000000000000000000000000000000"

    fun of(
        fileName: String,
        assets: List<Asset> = emptyList(),
        components: List<Component> = emptyList(),
        notes: List<ComponentNote> = emptyList(),
        level: CoverageLevel = CoverageLevel.FULL,
    ): Inventory = Inventory(
        subject = ScanSubject(
            fileName = fileName, sha256 = ZERO_SHA, kind = InputKind.APK, platform = Platform.ANDROID, appId = null, versionName = null,
            versionCode = null, provenance = ArtefactProvenance(ZERO_SHA, sortedMapOf(), emptyList(), null, "unknown"), sdkSubject = null,
        ),
        components = components.sortedDistinct(ModelOrder.component),
        assets = assets.sortedDistinct(ModelOrder.asset),
        componentNotes = notes.sortedDistinct(ModelOrder.componentNote),
        coverage = Coverage(level, 0, 0, emptyList(), emptyList()),
        diagnostics = emptyList(),
        toolInfo = ToolInfo("0.0.0-test", null, PackRef("test", "0", DAY, DAY, custom = false), DAY, DAY),
        runInfo = RunInfo(DAY, sortedMapOf(), emptyList(), null, deterministic = true, scanComplete = true, exitCode = 0, exitReasons = emptyList(), warnings = emptyList()),
    )
}
