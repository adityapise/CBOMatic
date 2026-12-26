package dev.cbomatic.engine.supplement

import dev.cbomatic.api.CodeMeanings
import dev.cbomatic.api.FieldPath
import dev.cbomatic.api.KeyTemplateProps
import dev.cbomatic.api.Provenance
import dev.cbomatic.engine.merge.MergedAsset
import kotlinx.serialization.Serializable

/**
 * The v0.1 supplement after loading ([SupplementLoader], §8.9): `assets[]` entries keyed by bomRef. Values are already
 * validated against the CycloneDX enums and `date-time`. The `product:` block is resolved by the CLI into the product
 * options (precedence CLI > supplement > default, §8.5), not here. Travels to the child inside the job file.
 */
@Serializable
public data class Supplement(val sha256: String, val assets: List<SupplementAsset>)

/** One `assets[]` entry: `bomRef` plus any of `id`, `state`, `creationDate`, `activationDate`. */
@Serializable
public data class SupplementAsset(
    val bomRef: String,
    val id: String? = null,
    val state: String? = null,
    val creationDate: String? = null,
    val activationDate: String? = null,
) {
    /** The declared fields as (field path, value), in a fixed order. */
    public val fields: List<Pair<FieldPath, String>>
        get() = listOfNotNull(id?.let { ID to it }, state?.let { STATE to it }, creationDate?.let { CREATION to it }, activationDate?.let { ACTIVATION to it })

    public companion object {
        public val ID: FieldPath = FieldPath("relatedCryptoMaterialProperties.id")
        public val STATE: FieldPath = FieldPath("relatedCryptoMaterialProperties.state")
        public val CREATION: FieldPath = FieldPath("relatedCryptoMaterialProperties.creationDate")
        public val ACTIVATION: FieldPath = FieldPath("relatedCryptoMaterialProperties.activationDate")
    }
}

/** Result of applying a supplement: assets with provenance, orphaned bomRefs (sorted) and `CBM-W006` warnings. */
public data class SupplementOutcome(val assets: List<MergedAsset>, val orphaned: List<String>, val warnings: List<String>)

/** The supplement APPLY step (pipeline: merger → **supplement** → policy). The loader that builds [Supplement] is P20. */
public fun interface SupplementApplier {
    public fun apply(assets: List<MergedAsset>, supplement: Supplement): SupplementOutcome
}

/**
 * §6.1 and §8.9 rules: a declared value never replaces an observed one. Per field: nothing observed → `DECLARED`; equal
 * to the observed value → `OBSERVED_AND_DECLARED`; different → `CONFLICT`, the observed value stays in the asset's
 * properties and the declared value is kept in `declared` (the policy key `provenanceConflict` then raises
 * `SUPPLEMENT-CONFLICT`). A bomRef that matches no asset is orphaned: `CBM-W006`.
 */
public class DefaultSupplementApplier : SupplementApplier {
    override fun apply(assets: List<MergedAsset>, supplement: Supplement): SupplementOutcome {
        val byRef = supplement.assets.groupBy { it.bomRef }
        val known = assets.map { it.bomRef }.toSet()
        val out = assets.map { a ->
            val entries = byRef[a.bomRef] ?: return@map a
            val provenance = a.provenance.toSortedMap()
            val declared = a.declared.toSortedMap()
            for ((field, value) in entries.flatMap { it.fields }) {
                val observed = observed(a, field)
                provenance[field] = when {
                    observed == null -> Provenance.DECLARED
                    observed == value -> Provenance.OBSERVED_AND_DECLARED
                    else -> Provenance.CONFLICT
                }
                declared[field] = value
            }
            a.copy(provenance = provenance, declared = declared)
        }
        val orphaned = byRef.keys.filter { it !in known }.sorted()
        return SupplementOutcome(out, orphaned, orphaned.map { CodeMeanings.line(W006, it) })
    }

    /** The value the artefact shows for [field], or null when it is not observable: a key template's alias is its id. */
    private fun observed(a: MergedAsset, field: FieldPath): String? {
        val p = a.props
        return if (field == SupplementAsset.ID && p is KeyTemplateProps) p.alias else null
    }

    public companion object {
        public const val W006: String = "CBM-W006"
    }
}
