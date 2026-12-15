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
package com.ibm.plugin;

import com.ibm.rules.SonarRuleMetadata;
import java.util.Collections;
import java.util.Objects;
import java.util.Set;
import org.sonar.api.server.rule.RulesDefinition;

public class CxxScannerRuleDefinition implements RulesDefinition {
    public static final String REPOSITORY_KEY = "sonar-cxx-crypto";
    public static final String REPOSITORY_NAME = "Sonar Cryptography";

    /** The language key sonar-cxx analyzes C and C++ files under. */
    public static final String LANGUAGE_KEY = "cxx";

    // Add the rule keys of the rules which need to be considered as template-rules
    private static final Set<String> RULE_TEMPLATES_KEY = Collections.emptySet();

    private static final String RESOURCE_BASE_PATH = "/org/sonar/l10n/cxx/rules/cxx";

    @Override
    public void define(Context context) {
        // Add the annotated checks and their metadata to the language repository.
        NewRepository repository =
                context.createRepository(REPOSITORY_KEY, LANGUAGE_KEY).setName(REPOSITORY_NAME);
        SonarRuleMetadata.load(repository, CxxRuleList.getChecks(), RESOURCE_BASE_PATH);
        setTemplates(repository);

        repository.done();
    }

    private static void setTemplates(NewRepository repository) {
        RULE_TEMPLATES_KEY.stream()
                .map(repository::rule)
                .filter(Objects::nonNull)
                .forEach(rule -> rule.setTemplate(true));
    }
}
