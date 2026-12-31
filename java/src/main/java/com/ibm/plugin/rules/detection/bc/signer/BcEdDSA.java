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
package com.ibm.plugin.rules.detection.bc.signer;

import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/** The static functions that sign and verify without a {@code Signer}. */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcEdDSA extends DetectionRuleSet<Tree> {

    @Nonnull
    private static IDetectionRule<Tree> rule(
            @Nonnull String algorithm, @Nonnull String method, @Nonnull String prehashMethod) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes("org.bouncycastle.math.ec.rfc8032." + algorithm)
                .forMethods(method, prehashMethod)
                .shouldBeDetectedAs(new ValueActionFactory<>(algorithm + "." + method))
                .withAnyParameters()
                .buildForContext(new SignatureContext())
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(
                rule("Ed25519", "sign", "signPrehash"),
                rule("Ed25519", "verify", "verifyPrehash"),
                rule("Ed448", "sign", "signPrehash"),
                rule("Ed448", "verify", "verifyPrehash"));
    }
}
