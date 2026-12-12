/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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
package com.ibm.plugin.rules.detection.bc.asymmetrickeypair;

import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the construction of the Bouncy Castle {@code AsymmetricCipherKeyPairGenerator}
 * implementations, and follows the {@code init} call on each generator to capture its key size or
 * parameter set.
 *
 * <p>Each nested class lists the generators of one range of releases, which {@code
 * BouncyCastleVersionRangeTest} checks against every release. A generator Bouncy Castle moved
 * appears once per package, in the class of the range it lived there.
 *
 * <p>Types are matched exactly: {@code SM2KeyPairGenerator} and {@code DSTU4145KeyPairGenerator}
 * extend {@code ECKeyPairGenerator}, and matching subtypes would report them twice.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcAsymmetricCipherKeyPairGenerators extends DetectionRuleSet<Tree> {

    private static final String GENERATORS = "org.bouncycastle.crypto.generators.";
    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String LEGACY = "org.bouncycastle.pqc.legacy.crypto.";
    // from 1.84 on, Bouncy Castle moves withdrawn algorithms to pqc.legacy, without "crypto"
    private static final String RELOCATED = "org.bouncycastle.pqc.legacy.";

    /** Generators in every release. */
    @LibraryVersions(library = "bcprov", note = "every release")
    static final class AllReleases extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    GENERATORS + "RSAKeyPairGenerator",
                    GENERATORS + "DSAKeyPairGenerator",
                    GENERATORS + "DHKeyPairGenerator",
                    GENERATORS + "DHBasicKeyPairGenerator",
                    GENERATORS + "ElGamalKeyPairGenerator",
                    GENERATORS + "NaccacheSternKeyPairGenerator",
                    GENERATORS + "ECKeyPairGenerator",
                    GENERATORS + "SM2KeyPairGenerator",
                    GENERATORS + "DSTU4145KeyPairGenerator",
                    GENERATORS + "GOST3410KeyPairGenerator",
                    GENERATORS + "CramerShoupKeyPairGenerator",
                    GENERATORS + "Ed25519KeyPairGenerator",
                    GENERATORS + "Ed448KeyPairGenerator",
                    GENERATORS + "X25519KeyPairGenerator",
                    GENERATORS + "X448KeyPairGenerator",
                    PQC + "xwing.XWingKeyPairGenerator",
                    PQC + "falcon.FalconKeyPairGenerator",
                    PQC + "hqc.HQCKeyPairGenerator",
                    PQC + "newhope.NHKeyPairGenerator",
                    PQC + "ntru.NTRUKeyPairGenerator",
                    PQC + "ntruprime.NTRULPRimeKeyPairGenerator",
                    PQC + "ntruprime.SNTRUPrimeKeyPairGenerator",
                    PQC + "saber.SABERKeyPairGenerator",
                    PQC + "sphincs.SPHINCS256KeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.87", note = "moved to crypto.generators")
    static final class Until187 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    PQC + "lms.HSSKeyPairGenerator",
                    PQC + "lms.LMSKeyPairGenerator",
                    PQC + "xmss.XMSSKeyPairGenerator",
                    PQC + "xmss.XMSSMTKeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.79", note = "Kyber, replaced by ML-KEM")
    static final class Until179 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "crystals.kyber.KyberKeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.81", note = "moved to pqc.legacy")
    static final class Until181 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    PQC + "gemss.GeMSSKeyPairGenerator",
                    LEGACY + "rainbow.RainbowKeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.82", note = "pqc.legacy.crypto removed")
    static final class Until182 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    LEGACY + "gmss.GMSSKeyPairGenerator",
                    LEGACY + "qtesla.QTESLAKeyPairGenerator",
                    LEGACY + "ntru.NTRUEncryptionKeyPairGenerator",
                    LEGACY + "ntru.NTRUSigningKeyPairGenerator",
                    LEGACY + "mceliece.McElieceKeyPairGenerator",
                    LEGACY + "mceliece.McElieceCCA2KeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.84", note = "moved to pqc.legacy")
    static final class Until184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    PQC + "bike.BIKEKeyPairGenerator",
                    PQC + "picnic.PicnicKeyPairGenerator",
                    PQC + "rainbow.RainbowKeyPairGenerator",
                    PQC + "sphincsplus.SPHINCSPlusKeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.86", note = "removed from pqc.crypto")
    static final class Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    PQC + "cmce.CMCEKeyPairGenerator",
                    PQC + "crystals.dilithium.DilithiumKeyPairGenerator",
                    PQC + "frodo.FrodoKeyPairGenerator");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.79",
            until = "1.86",
            note = "pqc.crypto copies, superseded by crypto.generators")
    static final class From179Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    PQC + "mldsa.MLDSAKeyPairGenerator",
                    PQC + "mlkem.MLKEMKeyPairGenerator",
                    PQC + "slhdsa.SLHDSAKeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.81", note = "added")
    static final class Since181 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    GENERATORS + "ECCSIKeyPairGenerator",
                    PQC + "mayo.MayoKeyPairGenerator",
                    PQC + "snova.SnovaKeyPairGenerator");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.81",
            until = "1.82",
            note = "GeMSS in pqc.legacy")
    static final class From181Until182 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(LEGACY + "gemss.GeMSSKeyPairGenerator");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.84",
            note = "copied to crypto.generators, or moved to pqc.legacy")
    static final class Since184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    GENERATORS + "MLDSAKeyPairGenerator",
                    GENERATORS + "MLKEMKeyPairGenerator",
                    GENERATORS + "SLHDSAKeyPairGenerator",
                    RELOCATED + "bike.BIKEKeyPairGenerator",
                    RELOCATED + "sphincsplus.SPHINCSPlusKeyPairGenerator");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.84",
            until = "1.86",
            note = "Picnic and Rainbow in pqc.legacy")
    static final class From184Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    RELOCATED + "picnic.PicnicKeyPairGenerator",
                    RELOCATED + "rainbow.RainbowKeyPairGenerator");
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.85", note = "copied to crypto.generators")
    static final class Since185 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    GENERATORS + "CMCEKeyPairGenerator", GENERATORS + "FrodoKEMKeyPairGenerator");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.86",
            note = "copied to crypto.generators, or moved to pqc.legacy")
    static final class Since186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    RELOCATED + "crystals.dilithium.DilithiumKeyPairGenerator",
                    GENERATORS + "HSSKeyPairGenerator",
                    GENERATORS + "LMSKeyPairGenerator",
                    GENERATORS + "XMSSKeyPairGenerator",
                    GENERATORS + "XMSSMTKeyPairGenerator");
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        AllReleases.class,
                        Until179.class,
                        Until181.class,
                        Until182.class,
                        Until184.class,
                        Until186.class,
                        Until187.class,
                        From179Until186.class,
                        Since181.class,
                        From181Until182.class,
                        Since184.class,
                        From184Until186.class,
                        Since185.class,
                        Since186.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }

    /** One constructor rule per generator, reported under its simple class name. */
    @Nonnull
    private static List<IDetectionRule<Tree>> constructors(@Nonnull String... generators) {
        return Stream.of(generators).map(BcAsymmetricCipherKeyPairGenerators::constructor).toList();
    }

    @Nonnull
    private static IDetectionRule<Tree> constructor(@Nonnull String generator) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(generator)
                .forConstructor()
                .shouldBeDetectedAs(
                        new ValueActionFactory<>(
                                generator.substring(generator.lastIndexOf('.') + 1)))
                .withAnyParameters()
                .buildForContext(new KeyContext(Map.of("kind", "KEY_PAIR_GENERATOR")))
                .inBundle(() -> "Bc")
                .withDependingDetectionRules(
                        RuleSets.rulesOf(BcAsymmetricCipherKeyPairGeneratorInit.class));
    }
}
