plugins { kotlin("multiplatform") version "2.5.0" }

kotlin {
    mingwX64()
    sourceSets {
        commonMain.dependencies {
            implementation("com.netonstream:openssl:${providers.gradleProperty("opensslVersion").get()}")
        }
        commonTest {
            kotlin.srcDir("../openssl/src/commonTest/kotlin")
            dependencies { implementation(kotlin("test")) }
        }
    }
}
