// ANCHOA Android wallet - Gradle (Kotlin DSL)
pluginManagement {
    repositories {
        google(); mavenCentral(); gradlePluginPortal()
    }
}
dependencyResolutionManagement {
    repositories { google(); mavenCentral() }
}
rootProject.name = "anchoa-wallet"
include(":app")