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
import com.ibm.plugin.rules.detection.bc.derivationfunction.BcDerivationFunction;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the construction of the Bouncy Castle {@code EncapsulatedSecretGenerator}s, and follows
 * the {@code generateEncapsulated} call on each.
 *
 * <p>Each nested class lists the generators of one range of releases, which {@code
 * BouncyCastleVersionRangeTest} checks against every release. A generator Bouncy Castle moved
 * appears once per package, in the class of the range it lived there.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcEncapsulatedSecretGenerator extends DetectionRuleSet<Tree> {

    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String KEMS = "org.bouncycastle.crypto.kems.";

    /** Generators in every release. */
    @LibraryVersions(library = "bcprov", note = "every release")
    static final class AllReleases extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.concat(
                            constructors(
                                    PQC + "hqc.HQCKEMGenerator",
                                    PQC + "ntru.NTRUKEMGenerator",
                                    PQC + "ntruprime.NTRULPRimeKEMGenerator",
                                    PQC + "ntruprime.SNTRUPrimeKEMGenerator",
                                    PQC + "saber.SABERKEMGenerator",
                                    PQC + "xwing.XWingKEMGenerator")
                                    .stream(),
                            Stream.of(
                                    kdfConstructor("RSAKEMGenerator", false),
                                    kdfConstructor("ECIESKEMGenerator", false),
                                    kdfConstructor("ECIESKEMGenerator", true)))
                    .toList();
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.79", note = "Kyber, replaced by ML-KEM")
    static final class Until179 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "crystals.kyber.KyberKEMGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.84", note = "moved to pqc.legacy")
    static final class Until184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "bike.BIKEKEMGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.86", note = "removed from pqc.crypto")
    static final class Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "cmce.CMCEKEMGenerator", PQC + "frodo.FrodoKEMGenerator");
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
            return constructors(PQC + "mlkem.MLKEMGenerator");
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
            return constructors(
                    KEMS + "MLKEMGenerator", "org.bouncycastle.pqc.legacy.bike.BIKEKEMGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.85", note = "copied to crypto.kems")
    static final class Since185 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(KEMS + "CMCEKEMGenerator", KEMS + "FrodoKEMGenerator");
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

    /** One rule per generator built from a {@code SecureRandom}, under its simple class name. */
    @Nonnull
    private static List<IDetectionRule<Tree>> constructors(@Nonnull String... generators) {
        return Stream.of(generators)
                .map(generator ->
                        new DetectionRuleBuilder<Tree>()
                                .createDetectionRule()
                                .forObjectTypes(generator)
                                .forConstructor()
                                .shouldBeDetectedAs(
                                        new ValueActionFactory<>(
                                                generator.substring(
                                                        generator.lastIndexOf('.') + 1)))
                                .withMethodParameter("java.security.SecureRandom")
                                .buildForContext(new KeyContext(Map.of("kind", "KEM")))
                                .inBundle(() -> "Bc")
                                .withDependingDetectionRules(
                                        RuleSets.rulesOf(BcGenerateEncapsulatedSecret.class)))
                .toList();
    }

    /**
     * The {@code crypto.kems} generator built from a key size, a {@code DerivationFunction} and a
     * {@code SecureRandom}, optionally followed by three boolean options.
     */
    @Nonnull
    private static IDetectionRule<Tree> kdfConstructor(
            @Nonnull String generator, boolean withOptions) {
        final IDetectionRule.ParametersFactoryBuilder<Tree> builder =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes(KEMS + generator)
                        .forConstructor()
                        .shouldBeDetectedAs(new ValueActionFactory<>(generator))
                        .withMethodParameter("int")
                        .shouldBeDetectedAs(new KeySizeFactory<>(Size.UnitType.BIT))
                        .asChildOfParameterWithId(-1)
                        .withMethodParameter("org.bouncycastle.crypto.DerivationFunction")
                        .addDependingDetectionRules(RuleSets.rulesOf(BcDerivationFunction.class))
                        .withMethodParameter("java.security.SecureRandom");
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
