import org.jetbrains.kotlin.gradle.dsl.JvmTarget

plugins {
    kotlin("jvm") version "2.1.0"
    `java-library`
    `maven-publish`
    signing
}

group = "ca.oxigen"
version = "0.1.2"

repositories { mavenCentral() }

dependencies {
    // CoroutineDispatcher is part of the public constructor, so consumers need the API.
    api("org.jetbrains.kotlinx:kotlinx-coroutines-core:1.9.0")
}

// Compiled with JDK 21, emitted as Java 11 bytecode so Android (minSdk 26) and older JVMs can load it.
kotlin {
    jvmToolchain(21)
    compilerOptions { jvmTarget.set(JvmTarget.JVM_11) }
}
java {
    sourceCompatibility = JavaVersion.VERSION_11
    targetCompatibility = JavaVersion.VERSION_11
    withSourcesJar()
    withJavadocJar()
}
tasks.withType<JavaCompile>().configureEach { options.release.set(11) }

sourceSets {
    // Conformance scenario run by tests/security/mobile-sdks.test.ts (not part of the library).
    create("scenario") {
        kotlin.srcDir("src/scenario/kotlin")
        compileClasspath += sourceSets.main.get().output + configurations.runtimeClasspath.get()
        runtimeClasspath += output + compileClasspath
    }
}

tasks.register<JavaExec>("run") {
    classpath = sourceSets["scenario"].runtimeClasspath
    mainClass.set("ScenarioKt")
}

tasks.jar {
    manifest { attributes("Automatic-Module-Name" to "ca.oxigen.auth.kotlin") }
}

publishing {
    publications {
        create<MavenPublication>("maven") {
            artifactId = "oxigen-auth-kotlin"
            from(components["java"])
            pom {
                name.set("Oxigen Auth for Kotlin and Android")
                description.set("Oxigen Auth for Android and Kotlin apps: system-browser sign-in with PKCE, secure session storage, refresh and sign-out.")
                url.set("https://github.com/oxigenapps/oxigen-auth-sdks")
                licenses {
                    license {
                        name.set("Apache License, Version 2.0")
                        url.set("https://www.apache.org/licenses/LICENSE-2.0.txt")
                    }
                }
                developers {
                    developer {
                        organization.set("Oxigen")
                        organizationUrl.set("https://github.com/oxigenapps")
                    }
                }
                scm {
                    connection.set("scm:git:https://github.com/oxigenapps/oxigen-auth-sdks.git")
                    url.set("https://github.com/oxigenapps/oxigen-auth-sdks/tree/main/kotlin")
                }
            }
        }
    }
    // The release workflow zips this directory and uploads it to the Maven Central Portal.
    repositories {
        maven {
            name = "staging"
            url = uri(layout.buildDirectory.dir("staging-deploy"))
        }
    }
}

// Signing keys come only from the CI environment (ORG_GRADLE_PROJECT_signingKey / signingPassword).
signing {
    val signingKey = findProperty("signingKey") as String?
    if (signingKey != null) {
        useInMemoryPgpKeys(signingKey, findProperty("signingPassword") as String?)
        sign(publishing.publications["maven"])
    }
}
