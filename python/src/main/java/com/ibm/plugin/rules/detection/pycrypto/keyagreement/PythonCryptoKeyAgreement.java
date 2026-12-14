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
package com.ibm.plugin.rules.detection.pycrypto.keyagreement;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.context.KeyAgreementContext;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.factory.KeyActionFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.pycrypto.publickey.PythonCryptoECC;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

@SuppressWarnings("java:S1192")
@LibraryVersions(library = "pycryptodome", since = "3.19.0", note = "added DH.key_agreement")
public final class PythonCryptoKeyAgreement extends DetectionRuleSet<Tree> {

    private PythonCryptoKeyAgreement() {
        // private
    }

    private static final IDetectionRule<Tree> IMPORT_X25519_PUBLIC_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Protocol.DH", "Cryptodome.Protocol.DH")
                    .forMethods("import_x25519_public_key")
                    .shouldBeDetectedAs(
                            new KeyActionFactory<>(KeyAction.Action.PUBLIC_KEY_GENERATION))
                    .withAnyParameters()
                    .buildForContext(new PublicKeyContext(Map.of("algorithm", "Curve25519")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> IMPORT_X25519_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Protocol.DH", "Cryptodome.Protocol.DH")
                    .forMethods("import_x25519_private_key")
                    .shouldBeDetectedAs(
                            new KeyActionFactory<>(KeyAction.Action.PRIVATE_KEY_GENERATION))
                    .withAnyParameters()
                    .buildForContext(new PrivateKeyContext(Map.of("algorithm", "Curve25519")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> IMPORT_X448_PUBLIC_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Protocol.DH", "Cryptodome.Protocol.DH")
                    .forMethods("import_x448_public_key")
                    .shouldBeDetectedAs(
                            new KeyActionFactory<>(KeyAction.Action.PUBLIC_KEY_GENERATION))
                    .withAnyParameters()
                    .buildForContext(new PublicKeyContext(Map.of("algorithm", "Curve448")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> IMPORT_X448_PRIVATE_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Protocol.DH", "Cryptodome.Protocol.DH")
                    .forMethods("import_x448_private_key")
                    .shouldBeDetectedAs(
                            new KeyActionFactory<>(KeyAction.Action.PRIVATE_KEY_GENERATION))
                    .withAnyParameters()
                    .buildForContext(new PrivateKeyContext(Map.of("algorithm", "Curve448")))
                    .withoutDependingDetectionRules();

    @LibraryVersions(
            library = "pycryptodome",
            since = "3.21.0",
            note = "added X25519 and X448 private key imports")
    static final class PrivateKeyImports extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(IMPORT_X25519_PRIVATE_KEY, IMPORT_X448_PRIVATE_KEY);
        }
    }

    @LibraryVersions(
            library = "pycryptodome",
            since = "3.21.0",
            note = "added X25519 and X448 public key imports")
    static final class PublicKeyImports extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(IMPORT_X25519_PUBLIC_KEY, IMPORT_X448_PUBLIC_KEY);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        // A static or ephemeral key can come from ECC or, since 3.21, a raw DH import.
        @Nonnull final List<IDetectionRule<Tree>> eccKeys = RuleSets.rulesOf(PythonCryptoECC.class);
        @Nonnull
        final List<IDetectionRule<Tree>> privateKeys =
                Stream.concat(eccKeys.stream(), RuleSets.rulesOf(PrivateKeyImports.class).stream())
                        .toList();
        @Nonnull
        final List<IDetectionRule<Tree>> publicKeys =
                Stream.concat(eccKeys.stream(), RuleSets.rulesOf(PublicKeyImports.class).stream())
                        .toList();
        return List.of(
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectExactTypes("Crypto.Protocol.DH", "Cryptodome.Protocol.DH")
                        .forMethods("key_agreement")
                        .shouldBeDetectedAs(new ValueActionFactory<>("ECDH"))
                        .withNamedMethodParameter("kdf", ANY)
                        .withOptionalNamedMethodParameter("static_priv", ANY)
                        .addDependingDetectionRules(privateKeys)
                        .withOptionalNamedMethodParameter("static_pub", ANY)
                        .addDependingDetectionRules(publicKeys)
                        .withOptionalNamedMethodParameter("eph_priv", ANY)
                        .addDependingDetectionRules(privateKeys)
                        .withOptionalNamedMethodParameter("eph_pub", ANY)
                        .addDependingDetectionRules(publicKeys)
                        .buildForContext(new KeyAgreementContext())
                        .withoutDependingDetectionRules());
    }
}
