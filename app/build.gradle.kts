plugins {
    alias(libs.plugins.android.application)
    alias(libs.plugins.kotlin.compose)
    alias(libs.plugins.ksp)
}

android {
    namespace = "com.adshield"
    compileSdk = 36

    defaultConfig {
        applicationId = "com.adshield"
        minSdk = 26
        targetSdk = 35
        versionCode = 1
        versionName = "1.0.0"
    }

    // التوقيع يقرأ مسار المفتاح وكلمته من متغيرات بيئة يضبطها build-release.ps1 (لا أسرار في الملفات)
    signingConfigs {
        create("release") {
            val ks = System.getenv("ADSHIELD_KS")
            if (ks != null) {
                storeFile = file(ks)
                storePassword = System.getenv("ADSHIELD_KS_PASS")
                keyAlias = "adshield"
                keyPassword = System.getenv("ADSHIELD_KS_PASS")
            }
        }
    }

    buildTypes {
        release {
            if (System.getenv("ADSHIELD_KS") != null) signingConfig = signingConfigs.getByName("release")
            isMinifyEnabled = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    buildFeatures { compose = true }

    testOptions { unitTests.isReturnDefaultValues = true }
}

dependencies {
    implementation(libs.androidx.core.ktx)
    implementation(libs.androidx.activity.compose)
    implementation(libs.androidx.lifecycle.viewmodel.compose)
    implementation(libs.androidx.lifecycle.runtime.compose)
    implementation(platform(libs.compose.bom))
    implementation(libs.compose.ui)
    implementation(libs.compose.material3)
    implementation(libs.compose.icons.core)
    implementation(libs.androidx.room.runtime)
    implementation(libs.androidx.room.ktx)
    ksp(libs.androidx.room.compiler)
    implementation(libs.androidx.work.runtime.ktx)
    implementation(libs.kotlinx.coroutines.android)

    testImplementation(libs.junit)
    testImplementation(libs.org.json)
}
