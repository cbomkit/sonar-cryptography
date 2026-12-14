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
package com.ibm.plugin.rules.detection.jca.cipher;

import static com.ibm.plugin.rules.detection.TypeShortcuts.BYTE_ARRAY_TYPE;
import static com.ibm.plugin.rules.detection.TypeShortcuts.CIPHER_TYPE;
import static com.ibm.plugin.rules.detection.TypeShortcuts.KEY_TYPE;
import static com.ibm.plugin.rules.detection.TypeShortcuts.STRING_TYPE;

import com.ibm.engine.model.CipherAction;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.factory.CipherActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.jca.keyspec.JcaKeySpec;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

@LibraryVersions(library = "jdk", platform = true, note = "every release")
public final class JcaCipherWrap extends DetectionRuleSet<Tree> {
    private static final IDetectionRule<Tree> CIPHER_WRAP_1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(CIPHER_TYPE)
                    .forMethods("wrap")
                    .shouldBeDetectedAs(new CipherActionFactory<>(CipherAction.Action.WRAP))
                    .withMethodParameter(KEY_TYPE)
                    .addDependingDetectionRules(RuleSets.rulesOf(JcaKeySpec.class))
                    .buildForContext(new CipherContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> CIPHER_UNWRAP_1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(CIPHER_TYPE)
                    .forMethods("unwrap")
                    .shouldBeDetectedAs(new CipherActionFactory<>(CipherAction.Action.UNWRAP))
                    .withMethodParameter(BYTE_ARRAY_TYPE)
                    .withMethodParameter(STRING_TYPE)
                    .withMethodParameter("int")
                    .buildForContext(new CipherContext())
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(CIPHER_WRAP_1, CIPHER_UNWRAP_1);
    }
}
