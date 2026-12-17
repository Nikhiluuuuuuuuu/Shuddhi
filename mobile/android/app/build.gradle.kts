import java.io.File
import org.gradle.api.tasks.Sync
import org.gradle.api.tasks.testing.logging.TestExceptionFormat

plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
    id("org.jetbrains.kotlin.plugin.compose")
}

val shuddhiVersion: String =
    (project.findProperty("shuddhiVersion") as String?)
        ?: System.getenv("SHUDDHI_VERSION")
        ?: "0.5.0"

android {
    namespace = "dev.shuddhi.android"
    compileSdk = 35

    defaultConfig {
        applicationId = "dev.shuddhi.android"
        minSdk = 26
        targetSdk = 35
        versionCode = 500
        versionName = shuddhiVersion

        ndk {
            abiFilters += listOf("arm64-v8a", "armeabi-v7a", "x86_64")
        }
    }

    buildFeatures {
        compose = true
        buildConfig = true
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

    testOptions {
        unitTests {
            isIncludeAndroidResources = true
            all { testTask ->
                val shuddhiRepoRoot: File = rootProject.projectDir.parentFile.parentFile
                val shuddhiHostFfiDir: String =
                    (project.findProperty("shuddhiHostFfiDir") as String?)
                        ?: System.getenv("CARGO_TARGET_DIR")?.let { File(it, "release").absolutePath }
                        ?: File(shuddhiRepoRoot, "target/release").absolutePath
                testTask.dependsOn("prepareHostJnaBoot")
                testTask.systemProperty(
                    "jna.boot.library.path",
                    layout.buildDirectory.dir("host-jna-boot").get().asFile.absolutePath
                )
                testTask.systemProperty("jna.library.path", shuddhiHostFfiDir)
                testTask.testLogging {
                    events("passed", "skipped", "failed")
                    exceptionFormat = TestExceptionFormat.FULL
                    showStandardStreams = true
                }
            }
        }
    }

    packaging {
        jniLibs {
            useLegacyPackaging = false
        }
    }

    lint {
        disable += "NullSafeMutableLiveData"
    }
}

dependencies {
    implementation(platform("androidx.compose:compose-bom:2025.09.00"))
    implementation("androidx.compose.material3:material3")
    implementation("androidx.compose.ui:ui")
    implementation("androidx.compose.ui:ui-graphics")
    implementation("androidx.compose.foundation:foundation")
    implementation("androidx.activity:activity-compose:1.10.1")
    implementation("androidx.core:core-ktx:1.15.0")
    implementation("net.java.dev.jna:jna:5.15.0@aar")

    testImplementation("junit:junit:4.13.2")
    testImplementation("org.robolectric:robolectric:4.14.1")
    testImplementation("androidx.test:core:1.6.1")
}

val hostJnaConfig = configurations.detachedConfiguration(
    dependencies.create("net.java.dev.jna:jna:5.15.0")
).apply {
    isTransitive = false
}

tasks.register<Sync>("prepareHostJnaBoot") {
    val osName = System.getProperty("os.name").lowercase()
    val osArch = System.getProperty("os.arch").lowercase()
    val prefix = when {
        osName.contains("linux") && (osArch == "amd64" || osArch == "x86_64") -> "linux-x86-64"
        osName.contains("linux") && osArch == "aarch64" -> "linux-aarch64"
        osName.contains("mac") && osArch == "aarch64" -> "darwin-aarch64"
        osName.contains("mac") -> "darwin-x86-64"
        osName.contains("win") && (osArch == "amd64" || osArch == "x86_64") -> "win32-x86-64"
        else -> "linux-x86-64"
    }
    from({ hostJnaConfig.map { zipTree(it) } }) {
        include("com/sun/jna/$prefix/*")
        eachFile { path = name }
        includeEmptyDirs = false
    }
    into(layout.buildDirectory.dir("host-jna-boot"))
}
