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
package com.ibm.plugin.rules.detection.bc.messagesigner;

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSet;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.plugin.rules.detection.bc.digest.BcDigests;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the construction of the Bouncy Castle {@code MessageSigner} implementations, which are
 * initialised through {@link BcMessageSignerInit}, and includes the {@link
 * BcStateAwareMessageSigner}s.
 *
 * <p>Each nested class lists the signers of one range of releases, which {@code
 * BouncyCastleVersionRangeTest} checks against every release. A signer Bouncy Castle moved appears
 * once per package, in the class of the range it lived there.
 */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcMessageSigner extends DetectionRuleSet<Tree> {

    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String LEGACY = "org.bouncycastle.pqc.legacy.";

    /** Signers in every release. */
    @LibraryVersions(library = "bcprov", note = "every release")
    static final class AllReleases extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.concat(
                            constructors(PQC + "falcon.FalconSigner").stream(),
                            Stream.of(sphincs256Constructor()))
                    .toList();
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.81", note = "moved to pqc.legacy.crypto")
    static final class Until181 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "gemss.GeMSSSigner", LEGACY + "crypto.rainbow.RainbowSigner");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.82", note = "pqc.legacy.crypto removed")
    static final class Until182 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    LEGACY + "crypto.gmss.GMSSSigner" /* only constructor with parameter */,
                    LEGACY + "crypto.qtesla.QTESLASigner");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.84", note = "moved to pqc.legacy")
    static final class Until184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                    PQC + "picnic.PicnicSigner",
                    PQC + "rainbow.RainbowSigner",
                    PQC + "sphincsplus.SPHINCSPlusSigner");
        }
    }

    @LibraryVersions(library = "bcprov", until = "1.86", note = "moved to pqc.legacy")
    static final class Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "crystals.dilithium.DilithiumSigner");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            until = "1.87",
            note = "moved to crypto.signers, matched by BcHashBasedSigner")
    static final class Until187 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "lms.HSSSigner", PQC + "lms.LMSSigner");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.79",
            until = "1.86",
            note = "removed from pqc.crypto.slhdsa")
    static final class From179Until186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(slhDsaConstructor(PQC + "slhdsa.SLHDSASigner"));
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.81", note = "added")
    static final class Since181 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(PQC + "mayo.MayoSigner", PQC + "snova.SnovaSigner");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.81",
            until = "1.82",
            note = "GeMSS in pqc.legacy.crypto")
    static final class From181Until182 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(LEGACY + "crypto.gemss.GeMSSSigner");
        }
    }

    @LibraryVersions(
            library = "bcprov",
            since = "1.84",
            note = "SLH-DSA copied to crypto.signers, SPHINCS+ moved to pqc.legacy")
    static final class Since184 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.concat(
                            Stream.of(
                                    slhDsaConstructor(
                                            "org.bouncycastle.crypto.signers.SLHDSASigner")),
                            constructors(LEGACY + "sphincsplus.SPHINCSPlusSigner").stream())
                    .toList();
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
            return constructors(LEGACY + "picnic.PicnicSigner", LEGACY + "rainbow.RainbowSigner");
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.86", note = "Dilithium moved to pqc.legacy")
    static final class Since186 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(LEGACY + "crystals.dilithium.DilithiumSigner");
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        AllReleases.class,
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
                        Since186.class,
                        BcStateAwareMessageSigner.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }

    /**
     * One constructor rule per signer, reported under its simple class name. Any constructor
     * matches, because some take arguments that do not matter here.
     */
    @Nonnull
    private static List<IDetectionRule<Tree>> constructors(@Nonnull String... signers) {
        return Stream.of(signers)
                .map(signer ->
                        new DetectionRuleBuilder<Tree>()
                                .createDetectionRule()
                                .forObjectTypes(signer)
                                .forConstructor()
                                .shouldBeDetectedAs(new ValueActionFactory<>(simpleName(signer)))
                                .withAnyParameters()
                                .buildForContext(
                                        new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                                .inBundle(() -> "Bc")
                                .withDependingDetectionRules(
                                        RuleSets.rulesOf(BcMessageSignerInit.class)))
                .toList();
    }

    @Nonnull
    private static IDetectionRule<Tree> slhDsaConstructor(@Nonnull String signer) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(signer)
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>("SLHDSASigner"))
                .withoutParameters()
                .buildForContext(new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                .inBundle(() -> "Bc")
                .withDependingDetectionRules(RuleSets.rulesOf(BcMessageSignerInit.class));
    }

    @Nonnull
    private static IDetectionRule<Tree> sphincs256Constructor() {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(PQC + "sphincs.SPHINCS256Signer")
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>("SPHINCS256Signer"))
                .withMethodParameter("org.bouncycastle.crypto.Digest")
                .addDependingDetectionRules(
                        RuleSet.of(BcDigests.class)
                                .withOverrides(
                                        new DigestContext(Map.of("kind", "ASSET_COLLECTION"))))
                .withMethodParameter("org.bouncycastle.crypto.Digest")
                .addDependingDetectionRules(
                        RuleSet.of(BcDigests.class)
                                .withOverrides(
                                        new DigestContext(Map.of("kind", "ASSET_COLLECTION"))))
                .buildForContext(new SignatureContext(Map.of("kind", "MESSAGE_SIGNER")))
                .inBundle(() -> "Bc")
                .withDependingDetectionRules(RuleSets.rulesOf(BcMessageSignerInit.class));
    }

    @Nonnull
    private static String simpleName(@Nonnull String type) {
        return type.substring(type.lastIndexOf('.') + 1);
    }
}
