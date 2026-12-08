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

import static java.nio.file.StandardCopyOption.ATOMIC_MOVE
import static java.nio.file.StandardCopyOption.REPLACE_EXISTING

// Every language variant shares one plugin key and uses the same local filename.
def pluginsDir = project.basedir.toPath().parent.resolve('.SonarQube/plugins')
def installedJar = pluginsDir.resolve("${project.artifactId}-${project.version}.jar")
Files.createDirectories(pluginsDir)

// Stage the shaded JAR so SonarQube only sees a complete file at the install path.
def stagedJar = Files.createTempFile(pluginsDir, "${project.artifactId}-", '.tmp')
try {
    Files.copy(project.artifact.file.toPath(), stagedJar, REPLACE_EXISTING)
    Files.move(stagedJar, installedJar, ATOMIC_MOVE)
} finally {
    Files.deleteIfExists(stagedJar)
}
