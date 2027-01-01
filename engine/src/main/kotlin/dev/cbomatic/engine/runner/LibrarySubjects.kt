package dev.cbomatic.engine.runner

import dev.cbomatic.api.LibraryMetadata
import dev.cbomatic.api.LibrarySubject
import dev.cbomatic.api.ProductOptionKeys
import dev.cbomatic.api.wellFormed

/**
 * The name and version of a scanned library. Name: `--subject-name`, the supplement's `product.name`, the only
 * `pom.properties` of the main jar, the manifest package, the file name. Version: `--subject-version`, the supplement,
 * that `pom.properties`, the manifest `versionName`, else none: never the file name.
 */
internal object LibrarySubjects {
    fun resolve(options: Map<String, String>, meta: LibraryMetadata?, fileName: String): LibrarySubject {
        val (name, nameSource) = first(
            options[OptionKeys.SUBJECT_NAME] to "--subject-name", options[ProductOptionKeys.PRODUCT_NAME] to SUPPLEMENT, meta?.pomName to POM,
            meta?.manifestPackage to "manifest package",
        ) ?: (fileName to "file name")
        val own = first(meta?.pomVersion to POM, meta?.manifestVersionName to "manifest versionName")
        val version = first(options[OptionKeys.SUBJECT_VERSION] to "--subject-version", options[ProductOptionKeys.PRODUCT_VERSION] to SUPPLEMENT) ?: own
        val fromPom = nameSource == POM && version?.second == POM
        return LibrarySubject(
            name.wellFormed(), nameSource, version?.first?.wellFormed(), version?.second ?: "not determined", meta?.pomGroup.takeIf { fromPom },
            manifestPackage = meta?.manifestPackage, fileVersion = own?.first?.wellFormed(), fileVersionSource = own?.second,
        )
    }

    private const val POM = "pom.properties"
    private const val SUPPLEMENT = "supplement"

    private fun first(vararg candidates: Pair<String?, String>): Pair<String, String>? =
        candidates.firstNotNullOfOrNull { (value, source) -> value?.takeIf { it.isNotBlank() }?.let { it to source } }
}
