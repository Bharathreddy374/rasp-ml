import java.util.Properties

plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

// The deployed collector (AWS). Debug builds can point elsewhere:
//   .\gradlew.bat :app:installDebug -PdevCollectorUrl=http://192.168.1.5:8000/v1/collect
val AWS_COLLECTOR = "https://api-ai.dev.adapid.link/rasp/v1/collect"

// Release signing: keystore.properties (git-ignored) with storeFile, storePassword, keyAlias, keyPassword.
// Without it, release builds are signed with the debug key so they can still be installed for testing.
val releaseKeys = Properties().apply {
    val f = rootProject.file("keystore.properties")
    if (f.exists()) f.inputStream().use { load(it) }
}

android {
    namespace = "com.example.demo"
    compileSdk {
        version = release(37)
    }

    defaultConfig {
        applicationId = "com.example.demo"
        minSdk = 24
        targetSdk = 37
        versionCode = 6
        versionName = "2.0-shield"

        testInstrumentationRunner = "androidx.test.runner.AndroidJUnitRunner"
        // Release builds must talk to the backend over HTTPS only.
        manifestPlaceholders["usesCleartextTraffic"] = "false"
        buildConfigField("String", "COLLECTOR_URL", "\"$AWS_COLLECTOR\"")
        // Layer 7: release builds show only the server's decision, never which check fired.
        buildConfigField("boolean", "SHOW_CHECK_DETAILS", "false")

        externalNativeBuild {
            cmake {
                // Layer 1: a fresh obfuscation seed for every build (strings, check order).
                arguments += "-DSHIELD_SEED=${(System.nanoTime() xor 0x5DEECE66DL) and 0x7fffffffL}"
            }
        }
        ndk {
            // The phones we support; keeps the server's copy of each native build small.
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    signingConfigs {
        if (releaseKeys.isNotEmpty()) {
            create("release") {
                storeFile = rootProject.file(releaseKeys.getProperty("storeFile"))
                storePassword = releaseKeys.getProperty("storePassword")
                keyAlias = releaseKeys.getProperty("keyAlias")
                keyPassword = releaseKeys.getProperty("keyPassword")
            }
        }
    }

    buildTypes {
        debug {
            // Installs next to the store build (a different signing key) instead of replacing it.
            applicationIdSuffix = ".shield"
            // Debug builds may reach a laptop backend on the LAN over plain HTTP.
            manifestPlaceholders["usesCleartextTraffic"] = "true"
            buildConfigField("String", "COLLECTOR_URL",
                "\"${project.findProperty("devCollectorUrl") ?: AWS_COLLECTOR}\"")
            buildConfigField("boolean", "SHOW_CHECK_DETAILS", "true")
        }
        release {
            // Layer 1: R8 shrinks, optimises and renames everything not explicitly kept.
            optimization {
                enable = true
                packageScope = setOf("androidx.**", "kotlin.**", "kotlinx.**", "com.example.**")
            }
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
            signingConfig = signingConfigs.findByName("release") ?: signingConfigs.getByName("debug")
            // Testing a release build against a laptop backend: -PdevCollectorUrl=http://...
            project.findProperty("devCollectorUrl")?.let {
                buildConfigField("String", "COLLECTOR_URL", "\"$it\"")
                manifestPlaceholders["usesCleartextTraffic"] = "true"
                applicationIdSuffix = ".shield"
            }
        }
    }
    // Native shield (app/src/main/cpp). Gradle downloads this NDK / CMake if missing.
    ndkVersion = "28.2.13676358"
    externalNativeBuild {
        cmake {
            path = file("src/main/cpp/CMakeLists.txt")
            version = "3.22.1"
        }
    }
    packaging {
        // Keep the native library uncompressed and page-aligned inside the APK (mapped straight
        // from it), so the bytes the server checks are exactly the bytes in the APK.
        jniLibs.useLegacyPackaging = false
    }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_11
        targetCompatibility = JavaVersion.VERSION_11
    }
    buildFeatures {
        compose = true
        buildConfig = true
    }
}

dependencies {
    implementation(platform(libs.androidx.compose.bom))
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.compose.material3)
    implementation(libs.androidx.compose.ui)
    implementation(libs.androidx.compose.ui.graphics)
    implementation(libs.androidx.compose.ui.tooling.preview)
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.lifecycle.runtime.ktx)
    testImplementation(libs.junit)
    androidTestImplementation(platform(libs.androidx.compose.bom))
    androidTestImplementation(libs.androidx.compose.ui.test.junit4)
    androidTestImplementation(libs.androidx.espresso.core)
    androidTestImplementation(libs.androidx.junit)
    debugImplementation(libs.androidx.compose.ui.test.manifest)
    debugImplementation(libs.androidx.compose.ui.tooling)
}
