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
package com.ibm.plugin.rules.detection.jca.kem;

import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.KeyActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * {@code KEM.newEncapsulator} and {@code KEM.newDecapsulator}, which say whether the KEM found by
 * {@link JcaKEMGetInstance} encapsulates or decapsulates. Both take the key first and, in their
 * other overloads, a {@code SecureRandom} or algorithm parameters, so any arity is accepted.
 */
@LibraryVersions(
        library = "jdk",
        platform = true,
        since = "17",
        note = "JDK 21 API backported to 17u")
public final class JcaKEMOperations extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> NEW_ENCAPSULATOR =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("javax.crypto.KEM")
                    .forMethods("newEncapsulator")
                    .shouldBeDetectedAs(new KeyActionFactory<>(KeyAction.Action.ENCAPSULATION))
                    .withAnyParameters()
                    .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> NEW_DECAPSULATOR =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("javax.crypto.KEM")
                    .forMethods("newDecapsulator")
                    .shouldBeDetectedAs(new KeyActionFactory<>(KeyAction.Action.DECAPSULATION))
                    .withAnyParameters()
                    .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(NEW_ENCAPSULATOR, NEW_DECAPSULATOR);
    }
}
