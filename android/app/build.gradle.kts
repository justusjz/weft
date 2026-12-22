plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
}

android {
    namespace = "dev.nefario.weft"
    compileSdk {
        version = release(37) { minorApiLevel = 1 }
    }

    defaultConfig {
        applicationId = "dev.nefario.weft"
        minSdk = 29
        targetSdk = 36
        versionCode = 15
        versionName = "0.3.2"
        ndk {
            abiFilters += listOf("arm64-v8a", "x86_64")
        }
    }

    // Release builds are unsigned: signed ones only come from the release
    // workflow, which signs them with apksigner (hybrid keys Gradle can't
    // use, see README.md).
    buildTypes {
        release {
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    buildFeatures {
        compose = true
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    packaging {
        jniLibs {
            // extracted, so that they're mapped from the APK (16 KB aligned)
            useLegacyPackaging = false
        }
    }
}

// The JNI bridge (android/native), built with cargo and the NDK into
// src/main/jniLibs before every build; cargo only rebuilds what changed.
val buildNative = tasks.register<Exec>("buildNative") {
    description = "Builds libweft_android.so for the app's ABIs"
    val out = layout.projectDirectory.dir("src/main/jniLibs").asFile
    workingDir = rootProject.file("native")
    commandLine("./build.sh", out.absolutePath)
    environment("ANDROID_HOME", androidComponents.sdkComponents.sdkDirectory.get().asFile.absolutePath)
}
tasks.named("preBuild") { dependsOn(buildNative) }

dependencies {
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.material3)
    implementation(libs.compose.ui)
    implementation(libs.activity.compose)
    implementation(libs.core.ktx)
    implementation(libs.lifecycle.runtime.compose)
}
