buildscript {
  repositories {
    google()
    maven { url = uri("https://dl.google.com/dl/android/maven2/") }
    mavenCentral()
  }
}
plugins {
  id("com.android.application") version "8.5.2" apply false
  id("org.jetbrains.kotlin.android") version "1.9.24" apply false
}
