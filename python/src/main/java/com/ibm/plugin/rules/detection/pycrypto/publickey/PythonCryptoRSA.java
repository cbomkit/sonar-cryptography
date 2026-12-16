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
package com.ibm.plugin.rules.detection.pycrypto.publickey;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.context.PrivateKeyContext;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.factory.KeyActionFactory;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

// For RSA, DSA, and ECC keys there are corresponding signature or encryption schemes
// that use them as a parameter. In order the detect the key object in the context of
// these higher-level methods the corresponding rules are used as dependent rules.
@SuppressWarnings("java:S1192")
@LibraryVersions(library = "pycryptodome", note = "every release")
public final class PythonCryptoRSA extends DetectionRuleSet<Tree> {

    private PythonCryptoRSA() {
        // private
    }

    // RSA generate -> private key
    private static final IDetectionRule<Tree> RSA_GENERATE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.PublicKey.RSA", "Cryptodome.PublicKey.RSA")
                    .forMethods("generate")
                    //     .shouldBeDetectedAs(
                    //             new KeyActionFactory<>(KeyAction.Action.PRIVATE_KEY_GENERATION))
                    .withNamedMethodParameter("bits", "int")
                    .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                    .asChildOfParameterWithId(-1)
                    .withOptionalNamedMethodParameter("randfunc", ANY)
                    .withOptionalNamedMethodParameter("e", "int")
                    .buildForContext(new PrivateKeyContext(Map.of("algorithm", "RSA")))
                    .withoutDependingDetectionRules();

    @Nonnull
    private static IDetectionRule<Tree> rsaKey(@Nonnull String method) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes("Crypto.PublicKey.RSA", "Cryptodome.PublicKey.RSA")
                .forMethods(method)
                .shouldBeDetectedAs(new KeyActionFactory<>(KeyAction.Action.GENERATION))
                .withAnyParameters()
                .buildForContext(new KeyContext(Map.of("algorithm", "RSA")))
                .withoutDependingDetectionRules();
    }

    // RsaKey public_key -> public key
    private static final IDetectionRule<Tree> RSA_PUBLIC_KEY =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(
                            "Crypto.PublicKey.RSA.RsaKey",
                            "Crypto.PublicKey.RSA.generate",
                            "Crypto.PublicKey.RSA.construct",
                            "Crypto.PublicKey.RSA.import_key",
                            "Crypto.PublicKey.RSA.importKey",
                            "Cryptodome.PublicKey.RSA.RsaKey",
                            "Cryptodome.PublicKey.RSA.generate",
                            "Cryptodome.PublicKey.RSA.construct",
                            "Cryptodome.PublicKey.RSA.import_key",
                            "Cryptodome.PublicKey.RSA.importKey")
                    .forMethods("public_key")
                    .shouldBeDetectedAs(
                            new KeyActionFactory<>(KeyAction.Action.PUBLIC_KEY_GENERATION))
                    .withoutParameters()
                    .buildForContext(new PublicKeyContext(Map.of("algorithm", "RSA")))
                    .withoutDependingDetectionRules();

    @LibraryVersions(
            library = "pycryptodome",
            since = "3.4",
            note = "added RSA.import_key spelling")
    static final class Since34 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(rsaKey("import_key"));
        }
    }

    @LibraryVersions(library = "pycryptodome", since = "3.10.0", note = "added RsaKey.public_key")
    static final class Since310 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(RSA_PUBLIC_KEY);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        List.of(rsaKey("construct"), RSA_GENERATE),
                        RuleSets.rulesOf(Since34.class),
                        RuleSets.rulesOf(Since310.class))
                .flatMap(List::stream)
                .toList();
    }
}
