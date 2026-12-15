/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package com.ibm.plugin;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.sonar.api.Plugin;
import org.sonar.api.PropertyType;
import org.sonar.api.SonarEdition;
import org.sonar.api.SonarQubeSide;
import org.sonar.api.SonarRuntime;
import org.sonar.api.config.PropertyDefinition;
import org.sonar.api.config.PropertyDefinition.ConfigScope;
import org.sonar.api.internal.PluginContextImpl;
import org.sonar.api.internal.SonarRuntimeImpl;
import org.sonar.api.utils.Version;

class PluginTest {

    @Test
    void testExtensions() {
        // Register the same extensions SonarQube loads for an analysis.
        SonarRuntime runtime =
                SonarRuntimeImpl.forSonarQube(
                        Version.create(9, 5), SonarQubeSide.SCANNER, SonarEdition.COMMUNITY);
        Plugin.Context context = new PluginContextImpl.Builder().setSonarRuntime(runtime).build();
        CryptographyPlugin plugin = new CryptographyPlugin();
        plugin.define(context);

        // The behavior switch must be exposed as a boolean in global and project settings.
        List<?> extensions = context.getExtensions();
        PropertyDefinition behaviors =
                extensions.stream()
                        .filter(PropertyDefinition.class::isInstance)
                        .map(PropertyDefinition.class::cast)
                        .filter(property -> property.key().equals(Constants.BEHAVIORS_ENABLED))
                        .findFirst()
                        .orElseThrow();
        assertThat(behaviors.name()).isEqualTo("Behaviors (experimental)");
        assertThat(behaviors.type()).isEqualTo(PropertyType.BOOLEAN);
        assertThat(behaviors.defaultValue()).isEqualTo("false");
        assertThat(behaviors.global()).isTrue();
        assertThat(behaviors.configScopes()).containsExactly(ConfigScope.PROJECT);

        PropertyDefinition specVersion =
                extensions.stream()
                        .filter(PropertyDefinition.class::isInstance)
                        .map(PropertyDefinition.class::cast)
                        .filter(property -> property.key().equals(Constants.CBOM_SPEC_VERSION))
                        .findFirst()
                        .orElseThrow();
        assertThat(specVersion.configScopes()).containsExactly(ConfigScope.PROJECT);
        assertThat(specVersion.type()).isEqualTo(PropertyType.SINGLE_SELECT_LIST);
        assertThat(specVersion.options()).containsExactly("1.6", "1.7");
        assertThat(specVersion.defaultValue()).isEqualTo("1.7");

        // The library releases are a project setting, read before any file is scanned.
        PropertyDefinition libraries =
                extensions.stream()
                        .filter(PropertyDefinition.class::isInstance)
                        .map(PropertyDefinition.class::cast)
                        .filter(property -> property.key().equals(Constants.LIBRARIES))
                        .findFirst()
                        .orElseThrow();
        assertThat(libraries.configScopes()).containsExactly(ConfigScope.PROJECT);
        assertThat(libraries.defaultValue()).isEmpty();
        assertThat(extensions).anyMatch(LibrarySelectionInitializer.class::equals);

        // The CBOM subject is a project setting; unset, the project key and version name it.
        PropertyDefinition purl =
                extensions.stream()
                        .filter(PropertyDefinition.class::isInstance)
                        .map(PropertyDefinition.class::cast)
                        .filter(property -> property.key().equals(Constants.CBOM_PURL))
                        .findFirst()
                        .orElseThrow();
        assertThat(purl.configScopes()).containsExactly(ConfigScope.PROJECT);
        assertThat(purl.defaultValue()).isEmpty();
    }
}
