// CBOMatic main build (DESIGN Appendix A.13). M0 spikes under spikes/ are separate builds (run with -p).
pluginManagement {
    includeBuild("build-logic")
    repositories {
        gradlePluginPortal()
        mavenCentral()
    }
}
dependencyResolutionManagement {
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        exclusiveContent {
            forRepository { google() }
            filter {
                includeGroup("com.android.tools.smali")
                includeGroup("com.android.tools")
                includeGroup("com.android.tools.build")
            }
        }
        mavenCentral()
    }
}
rootProject.name = "cbomatic"
include(":api", ":proto", ":engine", ":analyzers", ":outputs", ":cli", ":tools")
