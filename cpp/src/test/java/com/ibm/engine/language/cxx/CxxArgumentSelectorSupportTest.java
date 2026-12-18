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
package com.ibm.engine.language.cxx;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Handler;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.sonar.cxx.sslr.api.AstNode;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class CxxArgumentSelectorSupportTest {

    @Test
    void rejectsArgumentSelectors() {
        IDetectionRule<AstNode> rule =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectExactTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("f")
                        .withMethodParameter(MethodMatcher.ANY)
                        .addDependingDetectionRules(List.of(), Optional::of)
                        .buildForContext(new DigestContext())
                        .withoutDependingDetectionRules();
        CxxLanguageSupport cxxSupport = new CxxLanguageSupport();

        assertThatThrownBy(
                        () -> new DetectionStore<>(0, rule, null, new Handler<>(cxxSupport), null))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("argument selectors");
    }
}
