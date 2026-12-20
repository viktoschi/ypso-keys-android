plugins {
    id("com.android.application")
}

android {
    namespace = "de.viktoschi.ypsoextract"
    compileSdk = 35

    defaultConfig {
        applicationId = "de.viktoschi.ypsoextract"
        minSdk = 29
        targetSdk = 35
        versionCode = 2
        versionName = "1.1"
    }

    buildTypes {
        release {
            isMinifyEnabled = false
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
}
