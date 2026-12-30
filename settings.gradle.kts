pluginManagement {
  repositories {
    google()
    maven { url = uri("https://dl.google.com/dl/android/maven2/") }
    mavenCentral()
    gradlePluginPortal()
  }
}
dependencyResolutionManagement {
  repositoriesMode.set(RepositoriesMode.PREFER_PROJECT)
  repositories {
    google()
    maven { url = uri("https://dl.google.com/dl/android/maven2/") }
    mavenCentral()
  }
}
rootProject.name = "EnigmaX"
include(":app")
