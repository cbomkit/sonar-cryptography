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

// Use the language dependencies contributed by active profiles as the build selection.
def isLanguage = { it.groupId == project.groupId && !it.classifier }
def languages = project.activeProfiles.collectMany { it.dependencies }
        .findAll(isLanguage)
        .collect { it.artifactId }
        .toSorted()
        .unique()
if (languages.isEmpty()) {
    throw new IllegalStateException(
            'No library languages selected. Use -Psonar-cryptography-lib,assemble,<language> with one or more of java, python, csharp, go.')
}

// Filter adapters and tests within the standard Java source directories. A test that needs
// several languages lives under org/pqca/**/multilanguage/ and is kept only if all are selected.
def omittedLanguages = project.originalModel.profiles.findAll { profile ->
    profile.dependencies.any { isLanguage(it) && it.artifactId == profile.id }
}.collect { it.id } - languages
def excludes = omittedLanguages.collect { "org/pqca/**/${it}/**" }
if (!languages.containsAll(['java', 'python', 'csharp'])) {
    excludes << 'org/pqca/**/multilanguage/**'
}
project.properties.setProperty('library.language.excludes', excludes.join(','))

// Keep the checked-in frontend notices with the corresponding analyzer.
String resourcePath = new File(project.basedir, 'src/main/resources').absolutePath
def resources = project.resources.find { it.directory == resourcePath }
omittedLanguages.each { resources.addExclude("META-INF/third-party/analyzers/${it}-frontend-*/**") }

// Name custom builds after their selected languages, like custom plugin builds.
if (project.activeProfiles.any { it.id == 'assemble' || languages.contains(it.id) }) {
    project.build.finalName = "${project.artifactId}-${project.version}-${languages.join('-')}"
}
if (languages.contains('go')) {
    log.warn('This build bundles SonarGo under the Sonar Source-Available License v1.0 (SSAL). '
            + 'See META-INF/THIRD-PARTY-NOTICES.txt in the library JAR.')
}

// Shade copies the original model when it writes the consumer POM. Keep assembly profiles
// out of that POM so a consumer only resolves the dependencies of the artifact it installed.
project.originalModel.profiles.clear()
