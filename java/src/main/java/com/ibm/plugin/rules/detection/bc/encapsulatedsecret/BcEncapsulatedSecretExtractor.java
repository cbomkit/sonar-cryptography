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
package com.ibm.plugin.rules.detection.bc.encapsulatedsecret;

import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.bc.cipherparameters.BcCipherParameters;
import com.ibm.plugin.rules.detection.bc.derivationfunction.BcDerivationFunction;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the construction of the Bouncy Castle {@code EncapsulatedSecretExtractor}s.
 *
 * <p>Each nested class lists the extractors of one range of releases, which {@code
 * BouncyCastleVersionRangeTest} checks against every release. An extractor Bouncy Castle moved
 * appears once per package, in the class of the range it lived there.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcEncapsulatedSecretExtractor extends DetectionRuleSet<Tree> {

    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String KEMS = "org.bouncycastle.crypto.kems.";

    /** Extractors in every release. */
    @LibraryVersions(library = "bcprov", note = "every release")
    static final class AllReleases extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.concat(
                            constructors(
                                    PQC + "hqc.HQCKEMExtractor",
                                    PQC + "ntru.NTRUKEMExtractor",
                                    PQC + "ntruprime.NTRULPRimeKEMExtractor",
                                    PQC + "ntruprime.SNTRUPrimeKEMExtractor",
                                    PQC + "saber.SABERKEMExtractor",
                                    PQC + "xwing.XWingKEMExtractor")
                                    .stream(),
                            Stream.of(
                                    kdfConstructor(
                                            "RSAKEMExtractor",
                                            "org.bouncycastle.crypto.params.RSAKeyParameters",
                                            false),
                                    kdfConstructor(
                                            "ECIESKEMExtractor",
                                            "org.bouncycastle.crypto.params.ECPrivateKeyParameters",
                                            false),
                                    kdfConstructor(
                                            "ECIESKEMExtractor",
                                            "org.bouncycastle.crypto.params.ECPrivateKeyParameters",
                                            true)))
                    .toList();
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.79", note = "Kyber, replaced by ML-KEM")
    static final class Until179 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "crystals.kyber.KyberKEMExtractor");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.84", note = "moved to pqc.legacy")
    static final class Until184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "bike.BIKEKEMExtractor");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.86", note = "removed from pqc.crypto")
    static final class Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "cmce.CMCEKEMExtractor", PQC + "frodo.FrodoKEMExtractor");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.79",
            until = "1.86",
            note = "removed from pqc.crypto.mlkem")
    static final class From179Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(
                    mlKemConstructor(
                            PQC + "mlkem.MLKEMExtractor", PQC + "mlkem.MLKEMPrivateKeyParameters"));
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.84",
            note = "ML-KEM copied to crypto.kems, BIKE moved to pqc.legacy")
    static final class Since184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.concat(
                            Stream.of(
                                    mlKemConstructor(
                                            KEMS + "MLKEMExtractor",
                                            "org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters")),
                            constructors("org.bouncycastle.pqc.legacy.bike.BIKEKEMExtractor")
                                    .stream())
                    .toList();
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.85", note = "copied to crypto.kems")
    static final class Since185 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(KEMS + "CMCEKEMExtractor", KEMS + "FrodoKEMExtractor");
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        AllReleases.class,
                        Until179.class,
                        Until184.class,
                        Until186.class,
                        From179Until186.class,
                        Since184.class,
                        Since185.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }

    /**
     * One rule per extractor, reported under its simple class name. Any constructor matches,
     * because some take arguments that do not matter here.
     */
    @Nonnull
    private static List<IDetectionRule<Tree>> constructors(@Nonnull String... extractors) {
        return Stream.of(extractors)
                .map(extractor ->
                        new DetectionRuleBuilder<Tree>()
                                .createDetectionRule()
                                .forObjectTypes(extractor)
                                .forConstructor()
                                .shouldBeDetectedAs(
                                        new ValueActionFactory<>(
                                                extractor.substring(
                                                        extractor.lastIndexOf('.') + 1)))
                                .withAnyParameters()
                                .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                                .inBundle(() -> "Bc")
                                .withoutDependingDetectionRules())
                .toList();
    }

    /** The ML-KEM extractor, which follows its private key to capture the parameter set. */
    @Nonnull
    private static IDetectionRule<Tree> mlKemConstructor(
            @Nonnull String extractor, @Nonnull String privateKey) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(extractor)
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>("MLKEMExtractor"))
                .withMethodParameter(privateKey)
                .addDependingDetectionRules(RuleSets.rulesOf(BcCipherParameters.class))
                .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                .inBundle(() -> "Bc")
                .withoutDependingDetectionRules();
    }

    /**
     * The {@code crypto.kems} extractor built from a private key, a key size and a {@code
     * DerivationFunction}, optionally followed by three boolean options.
     */
    @Nonnull
    private static IDetectionRule<Tree> kdfConstructor(
            @Nonnull String extractor, @Nonnull String privateKey, boolean withOptions) {
        final IDetectionRule.ParametersFinalDetectionRuleBuilder<Tree> builder =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes(KEMS + extractor)
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>(extractor))
                        .withMethodParameter(privateKey)
                        .addDependingDetectionRules(RuleSets.rulesOf(BcCipherParameters.class))
                        .withMethodParameter("int")
                        .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                        .asChildOfParameterWithId(-1)
                        .withMethodParameter("org.bouncycastle.crypto.DerivationFunction")
                        .addDependingDetectionRules(RuleSets.rulesOf(BcDerivationFunction.class));
        final IDetectionRule.AddBundleDetectionRuleBuilder<Tree> built =
                withOptions
                        ? builder.withMethodParameter("boolean")
                                .withMethodParameter("boolean")
                                .withMethodParameter("boolean")
                                .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                        : builder.buildForContext(new KeyContext(Map.of("kind", "KEM")));
        return built.inBundle(() -> "Bc").withoutDependingDetectionRules();
    }
}
