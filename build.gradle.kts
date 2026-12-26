// Root project: no code. Plugin versions come from the catalog; modules apply them (DESIGN Appendix A.13).
plugins {
    alias(libs.plugins.kotlin.serialization) apply false
    alias(libs.plugins.protobuf) apply false
    alias(libs.plugins.cyclonedx) apply false
}
