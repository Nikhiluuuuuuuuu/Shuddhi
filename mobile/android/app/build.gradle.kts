import java.io.File

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

val shuddhiVersion: String =
    (project.findProperty("shuddhiVersion") as String?)
        ?: System.getenv("SHUDDHI_VERSION")
        ?: "0.4.1"

android {
    namespace = "dev.shuddhi.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.shuddhi.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 401
        versionName = shuddhiVersion

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    signingConfigs {
        val ksPath = System.getenv("SHUDDHI_ANDROID_KEYSTORE")
        if (!ksPath.isNullOrBlank() && File(ksPath).exists()) {
            create("release") {
                storeFile = File(ksPath)
                storePassword = System.getenv("SHUDDHI_ANDROID_STORE_PASS") ?: ""
                keyAlias = System.getenv("SHUDDHI_ANDROID_KEY_ALIAS") ?: "shuddhi"
                keyPassword = System.getenv("SHUDDHI_ANDROID_KEY_PASS") ?: ""
            }
        }
    }

    buildTypes {
        release {
            isMinifyEnabled = false
            isShrinkResources = false
            proguardFiles(
                getDefaultProguardFile("proguard-android-optimize.txt"),
                "proguard-rules.pro"
            )
            signingConfig = signingConfigs.findByName("release")
                ?: signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    kotlinOptions {
        jvmTarget = "17"
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }
}

dependencies {
    implementation("net.java.dev.jna:jna:5.15.0@aar")
}
