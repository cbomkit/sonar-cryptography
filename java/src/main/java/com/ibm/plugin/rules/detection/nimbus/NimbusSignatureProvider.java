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
package com.ibm.plugin.rules.detection.nimbus;

import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

@LibraryVersions(library = "nimbus-jose-jwt", note = "ECDSA verification and Ed25519 providers")
public final class NimbusSignatureProvider extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> ECDSA_VERIFIER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("com.nimbusds.jose.crypto.ECDSAVerifier")
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("ECDSAVerifier"))
                    .withAnyParameters()
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> ED25519_SIGNER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("com.nimbusds.jose.crypto.Ed25519Signer")
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("Ed25519Signer"))
                    .withAnyParameters()
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> ED25519_VERIFIER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("com.nimbusds.jose.crypto.Ed25519Verifier")
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("Ed25519Verifier"))
                    .withAnyParameters()
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(ECDSA_VERIFIER, ED25519_SIGNER, ED25519_VERIFIER);
    }
}
