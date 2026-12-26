package dev.cbomatic.cli.zoo

import dev.cbomatic.api.Inventory
import java.nio.file.Files
import java.nio.file.Path

/**
 * A plain-text listing of what one zoo scan reports (`build/reports/zoo/<artefact>.assets.txt`): one block per asset
 * and component, so that an expectation can be compared with the scan by hand (FIX04). Test output only.
 */
internal object InventoryDump {
    fun write(dir: Path, artefact: String, inv: Inventory) {
        val kinds = inv.components.associate { it.ref to it.kind.name }
        val text = buildString {
            append("coverage ${inv.coverage.level}\n")
            inv.coverage.signals.forEach { append("  signal ${it.code} ${it.affects ?: "-"} ${it.detail}\n") }
            inv.components.forEach { append("component ${it.ref} ${it.kind} ${it.name} ${it.version ?: "-"}\n") }
            inv.componentNotes.forEach { append("note ${it.componentRef} ${it.hit.ruleId} ${it.hit.severity}\n") }
            inv.assets.forEach { a ->
                append("asset ${a.bomRef} ${a.type} \"${a.name}\" ${a.status}/${a.quantumStatus}\n")
                append("  rules ${a.ruleHits.map { "${it.ruleId}:${it.severity}" }}\n")
                append("  props ${a.props}\n")
                append("  relations ${a.relations}\n")
                a.occurrences.forEach { o ->
                    append("  occ ${kinds[o.componentRef] ?: o.componentRef} ${o.usage} ${o.confidence} ${o.loc.file} ${o.loc.symbol ?: "-"} ${o.sinkApi ?: "-"}\n")
                }
            }
        }
        Files.createDirectories(dir)
        Files.writeString(dir.resolve("$artefact.assets.txt"), text)
    }
}
