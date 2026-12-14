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

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.plugin.rules.CxxInventoryRule;
import com.ibm.plugin.rules.CxxNoMD5UseRule;
import org.junit.jupiter.api.Test;
import org.sonar.api.server.rule.RulesDefinition;

class CxxCheckRegistrarTest {

    @Test
    void registersCryptographyChecksForMainSources() {
        // sonar-cxx runs the checks of the repository the registrar names.
        final CxxCheckRegistrar registrar = new CxxCheckRegistrar();
        assertThat(registrar.repositoryKey()).isEqualTo(CxxScannerRuleDefinition.REPOSITORY_KEY);
        assertThat(registrar.checkClasses())
                .containsExactly(CxxInventoryRule.class, CxxNoMD5UseRule.class);
    }

    @Test
    void definesEveryRuleWithItsMetadata() {
        // Loading fails for a rule without its .json and .html metadata.
        final RulesDefinition.Context context = new RulesDefinition.Context();
        new CxxScannerRuleDefinition().define(context);

        final RulesDefinition.Repository repository =
                context.repository(CxxScannerRuleDefinition.REPOSITORY_KEY);
        assertThat(repository).isNotNull();
        assertThat(repository.language()).isEqualTo(CxxScannerRuleDefinition.LANGUAGE_KEY);
        assertThat(repository.rules())
                .extracting(RulesDefinition.Rule::key)
                .containsExactlyInAnyOrder("Inventory", "CxxNoMD5use");
        assertThat(repository.rule("CxxNoMD5use").name())
                .isEqualTo("Do not use MD5 for cryptographic purposes like hashing");
    }
}
