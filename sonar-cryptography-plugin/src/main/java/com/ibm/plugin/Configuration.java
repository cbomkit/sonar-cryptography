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

import com.ibm.output.cyclondx.CBOMOptions;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.sonar.api.PropertyType;
import org.sonar.api.config.PropertyDefinition;
import org.sonar.api.config.PropertyDefinition.ConfigScope;

public final class Configuration {

    private Configuration() {}

    public static @Nonnull List<PropertyDefinition> getPropertyDefinitions() {
        return List.of(
                PropertyDefinition.builder(Constants.CBOM_OUTPUT_NAME)
                        .onConfigScopes(ConfigScope.PROJECT)
                        .subCategory(Constants.SUB_CATEGORY_GENERAL)
                        .name("CBOM filename")
                        .description("Filename for the generated CBOM")
                        .defaultValue(Constants.CBOM_OUTPUT_NAME_DEFAULT)
                        .build(),
                PropertyDefinition.builder(Constants.CBOM_SPEC_VERSION)
                        .onConfigScopes(ConfigScope.PROJECT)
                        .subCategory(Constants.SUB_CATEGORY_GENERAL)
                        .name("CBOM specification version")
                        .description("CycloneDX version of the generated CBOM.")
                        .type(PropertyType.SINGLE_SELECT_LIST)
                        .options(
                                CBOMOptions.SUPPORTED_VERSIONS.stream()
                                        .map(Version::getVersionString)
                                        .toList())
                        .defaultValue(CBOMOptions.DEFAULT.specVersion().getVersionString())
                        .build(),
                PropertyDefinition.builder(Constants.CBOM_PURL)
                        .onConfigScopes(ConfigScope.PROJECT)
                        .subCategory(Constants.SUB_CATEGORY_GENERAL)
                        .name("CBOM subject package URL")
                        .description(
                                "Package URL of the software the CBOM describes, e.g."
                                        + " pkg:maven/com.example/app@1.0.0. Leave empty to"
                                        + " identify it by the project key and version, as"
                                        + " pkg:generic/<project key>@<project version>.")
                        .build(),
                PropertyDefinition.builder(Constants.BEHAVIORS_ENABLED)
                        .onConfigScopes(ConfigScope.PROJECT)
                        .subCategory(Constants.SUB_CATEGORY_GENERAL)
                        .name("Behaviors (experimental)")
                        .description(
                                "Include security behavior annotations in the generated CBOM. "
                                        + "This experimental feature uses a draft CycloneDX taxonomy "
                                        + "and may change in future versions.")
                        .type(PropertyType.BOOLEAN)
                        .defaultValue("false")
                        .build(),
                PropertyDefinition.builder(Constants.LIBRARIES)
                        .onConfigScopes(ConfigScope.PROJECT)
                        .subCategory(Constants.SUB_CATEGORY_GENERAL)
                        .name("Library releases")
                        .description(
                                "Library releases the project uses, as library@version, comma"
                                        + " separated, e.g. bcprov@1.81. Only the rules for these"
                                        + " releases run, plus the platform rules (e.g. JCA); list"
                                        + " a platform too, e.g. jdk@17, to skip its rules for"
                                        + " other releases. Leave empty to run every rule.")
                        .build());
    }
}
