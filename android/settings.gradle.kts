/**
 * Settings for PayMedia Mobile Security Suite (PMSS) Android SDK.
 *
 * Declares all SDK modules and the sample application used for
 * integration testing and demonstration.
 */

pluginManagement {
    repositories {
        google()
        mavenCentral()
        gradlePluginPortal()
    }
}

dependencyResolutionManagement {
    @Suppress("UnstableApiUsage")
    repositoriesMode.set(RepositoriesMode.FAIL_ON_PROJECT_REPOS)
    repositories {
        google()
        mavenCentral()
    }
}

rootProject.name = "pmss-android"

include(":core")
include(":appshield")
include(":overlayshield")
include(":ratshield")
include(":deviceshield")
include(":sample-app")
// TODO: Enable once modules are complete
// include(":cryptoshield")
// include(":authshield")
// include(":biometricshield")
// include(":orchestration")
