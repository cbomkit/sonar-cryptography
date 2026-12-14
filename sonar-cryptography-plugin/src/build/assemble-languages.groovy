/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2026 PQCA
 *
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to you under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import java.nio.file.Files
import java.util.jar.JarFile
import javax.lang.model.SourceVersion

// Select the reactor modules contributed by active profiles, in effective POM order.
def isLanguageModule = { it.groupId == project.groupId && !it.classifier }
def profileModules = project.activeProfiles.collectMany { it.dependencies }
        .findAll(isLanguageModule)
        .collect { it.artifactId } as Set
def languageDependencies = project.dependencies.findAll {
    isLanguageModule(it) && profileModules.contains(it.artifactId)
}
def languageProfiles = project.originalModel.profiles.findAll { profile ->
    profile.id != 'plugin' && profile.dependencies.any(isLanguageModule)
}.collect { it.id }
if (languageDependencies.isEmpty()) {
    throw new IllegalStateException(
            "No language modules selected. Use -Passemble,<language> with one or more profiles: "
                    + languageProfiles.join(', '))
}

// Collect the metadata used by both Java registration and the SonarQube manifest.
def languageIds = new LinkedHashSet<String>()
def sonarLanguageKeys = new LinkedHashSet<String>()
def requiredPlugins = new LinkedHashMap<String, String>()
def serverRequirementFields = ['requiredPluginKey', 'requiredPluginVersionProperty']
String resourcePath = 'META-INF/cryptography/language.properties'
def sourceBuilder = new GeneratedLanguageModulesBuilder()

// Read each language's descriptor in the same order as the effective plugin POM.
for (def dependency : languageDependencies) {
    String coordinates = "${dependency.groupId}:${dependency.artifactId}"
    File artifact = project.artifacts.find {
        isLanguageModule(it) && it.artifactId == dependency.artifactId
    }?.file
    if (artifact == null || !artifact.exists()) {
        throw new IllegalStateException("Cannot resolve language module ${coordinates}")
    }

    Properties descriptor = readDescriptor(artifact, resourcePath)
    String id = requiredValue(descriptor, 'id', coordinates)
    String registrationClass = requiredValue(descriptor, 'registrationClass', coordinates)
    String languageKeys = requiredValue(descriptor, 'sonarLanguageKeys', coordinates)

    // Fail during generation if the module ID or server requirements are inconsistent.
    if (!(id ==~ /[A-Za-z0-9][A-Za-z0-9_.-]*/)) {
        throw new IllegalStateException("${coordinates}: Invalid language ID '${id}'")
    }
    if (!languageIds.add(id)) {
        throw new IllegalStateException("Duplicate language ID '${id}' in ${coordinates}")
    }
    if (serverRequirementFields.any { descriptor.containsKey(it) }) {
        String pluginKey = requiredValue(descriptor, 'requiredPluginKey', coordinates)
        String versionProperty = requiredValue(descriptor, 'requiredPluginVersionProperty', coordinates)
        String version = session.userProperties.getProperty(
                versionProperty, project.properties.getProperty(versionProperty))?.trim()
        if (!version) {
            throw new IllegalStateException("${coordinates}: Missing analyzer version property '${versionProperty}'")
        }
        String previousVersion = requiredPlugins.putIfAbsent(pluginKey, version)
        if (previousVersion != null && previousVersion != version) {
            throw new IllegalStateException("${coordinates}: Conflicting version for server plugin '${pluginKey}'")
        }
    }

    if (!SourceVersion.isName(registrationClass)) {
        throw new IllegalStateException("${coordinates}: Invalid registration class '${registrationClass}'")
    }

    // A module bundles the analyzer plugin it runs in when SonarQube provides none for its language.
    String bundledPluginClass = descriptor.getProperty('bundledPluginClass')?.trim()
    if (bundledPluginClass) {
        if (!SourceVersion.isName(bundledPluginClass)) {
            throw new IllegalStateException("${coordinates}: Invalid bundled plugin class '${bundledPluginClass}'")
        }
        sourceBuilder.addBundledPlugin(bundledPluginClass)
    }
    sonarLanguageKeys.addAll(languageKeys.split(',').collect { it.trim() })
    sourceBuilder.addLanguage(registrationClass)
}

// Surface the analyzer licence when the selected modules bundle SonarGo.
if (languageIds.contains('go')) {
    log.warn('This build bundles SonarGo under the Sonar Source-Available License v1.0 (SSAL). '
            + 'See META-INF/THIRD-PARTY-NOTICES.txt in the plugin JAR.')
}

// A bundled analyzer registers its languages, so the server must not have the analyzer installed too.
if (languageIds.contains('cpp')) {
    log.warn('This build bundles sonar-cxx under the GNU Lesser General Public License v3.0. '
            + 'See META-INF/THIRD-PARTY-NOTICES.txt in the plugin JAR. '
            + 'Do not install the sonar-cxx plugin on the same SonarQube server.')
}

// Pass the selected language keys and server requirements to Sonar packaging.
project.properties.setProperty('sonar.requiredForLanguages', sonarLanguageKeys.join(','))
if (!requiredPlugins.isEmpty()) {
    project.properties.setProperty('sonar.requirePlugins', requiredPlugins.collect { key, version ->
        "${key}:${version}"
    }.join(','))
}

// Give a custom selection a predictable name while retaining the default artifact name.
if (project.activeProfiles.any { it.id == 'assemble' || languageProfiles.contains(it.id) }) {
    String suffix = languageIds.toList().sort().join('-')
    project.build.finalName = "${project.artifactId}-${project.version}-${suffix}"
}

// Generate direct adapter references and register the output directory with Maven.
File sourceRoot = new File(project.build.directory, 'generated-sources/languages')
File generated = new File(sourceRoot, 'com/ibm/plugin/GeneratedLanguageModules.java')
Files.createDirectories(generated.parentFile.toPath())
generated.setText(sourceBuilder.build(), 'UTF-8')
project.addCompileSourceRoot(sourceRoot.absolutePath)

static Properties readDescriptor(File artifact, String path) {
    // Tests resolve the reactor's classes directories; packaging resolves its JARs.
    Properties descriptor = new Properties()
    if (artifact.isDirectory()) {
        File resource = new File(artifact, path)
        if (resource.isFile()) {
            resource.withInputStream { descriptor.load(it) }
            return descriptor
        }
    } else {
        boolean found = new JarFile(artifact).withCloseable { jar ->
            def entry = jar.getJarEntry(path)
            if (entry == null) {
                return false
            }
            jar.getInputStream(entry).withCloseable { descriptor.load(it) }
            return true
        }
        if (found) {
            return descriptor
        }
    }

    throw new IllegalStateException("Missing ${path} in ${artifact}")
}

static String requiredValue(Properties descriptor, String key, String coordinates) {
    String value = descriptor.getProperty(key)?.trim()
    if (!value) {
        throw new IllegalStateException("${coordinates}: Missing '${key}' in the language descriptor")
    }
    return value
}

final class GeneratedLanguageModulesBuilder {
    private static final String CLASS_HEADER = '''\
/*
 * Generated by assemble-languages.groovy.
 * SPDX-License-Identifier: Apache-2.0
 */
package com.ibm.plugin;

import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.api.Plugin;

final class GeneratedLanguageModules {
    static final List<LanguageRegistration> MODULES =
            List.of(
'''

    private final List<String> bundledPlugins = []
    private final List<String> moduleEntries = []
    private final List<String> registrationMethods = []

    void addBundledPlugin(String pluginClass) {
        bundledPlugins.add("        new ${pluginClass}().define(context);".toString())
    }

    void addLanguage(String registrationClass) {
        moduleEntries.add("                    register(new ${registrationClass}())".toString())
        registrationMethods.add(buildRegistration(registrationClass))
    }

    String build() {
        return new StringBuilder(CLASS_HEADER)
                .append(moduleEntries.join(',\n'))
                .append(');\n\n')
                .append('    private GeneratedLanguageModules() {}\n\n')
                .append('    static void defineBundledPlugins(@Nonnull Plugin.Context context) {\n')
                .append(bundledPlugins.collect { it + '\n' }.join(''))
                .append('    }\n\n')
                .append(registrationMethods.join('\n'))
                .append('}\n')
                .toString()
    }

    private static String buildRegistration(String registrationClass) {
        return """\
    @Nonnull
    private static LanguageRegistration register(@Nonnull ${registrationClass} module) {
        return new LanguageRegistration(
                module.ruleDefinitions(),
                () -> {
                    // Let the language adapter check availability before binding scanner callbacks.
                    if (!module.isScannerAvailable()) {
                        return Optional.empty();
                    }

                    return Optional.of(
                            new ScannerRegistration(
                                    module.scannerExtensions(),
                                    module::getDetectedNodes,
                                    module::reset,
                                    module::callContextStats,
                                    module::buildDetectionRules));
                });
    }
"""
    }
}
