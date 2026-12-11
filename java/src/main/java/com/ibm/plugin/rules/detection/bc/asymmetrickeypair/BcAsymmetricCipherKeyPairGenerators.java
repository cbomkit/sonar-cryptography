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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Detects the construction of the Bouncy Castle {@code AsymmetricCipherKeyPairGenerator}
 * implementations, and follows the {@code init} call on each generator to capture its key size or
 * parameter set.
 *
 * <p>Types are matched exactly: {@code SM2KeyPairGenerator} and {@code DSTU4145KeyPairGenerator}
 * extend {@code ECKeyPairGenerator}, and matching subtypes would report them twice.
 */
public final class BcAsymmetricCipherKeyPairGenerators extends DetectionRuleSet<Tree> {

    private static final String GENERATORS = "org.bouncycastle.crypto.generators.";
    private static final String PQC = "org.bouncycastle.pqc.crypto.";
    private static final String LEGACY = "org.bouncycastle.pqc.legacy.crypto.";

    /**
     * Generator class names and every package each one lives in. Bouncy Castle has moved some
     * generators between releases: GeMSS and Rainbow under {@code pqc.legacy}, and since 1.82
     * copies of the ML-DSA, ML-KEM, SLH-DSA, FrodoKEM, Classic McEliece, LMS, HSS, XMSS and XMSS^MT
     * ones under {@code crypto.generators}.
     */
    private static final Map<String, List<String>> GENERATOR_PACKAGES = new LinkedHashMap<>();

    static {
        // classical
        GENERATOR_PACKAGES.put("RSAKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("DSAKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("DHKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("DHBasicKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("ElGamalKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("NaccacheSternKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("ECKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("SM2KeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("DSTU4145KeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("GOST3410KeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("CramerShoupKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("ECCSIKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("Ed25519KeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("Ed448KeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("X25519KeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("X448KeyPairGenerator", List.of(GENERATORS));
        // post-quantum
        GENERATOR_PACKAGES.put("MLDSAKeyPairGenerator", List.of(PQC + "mldsa.", GENERATORS));
        GENERATOR_PACKAGES.put("MLKEMKeyPairGenerator", List.of(PQC + "mlkem.", GENERATORS));
        GENERATOR_PACKAGES.put("SLHDSAKeyPairGenerator", List.of(PQC + "slhdsa.", GENERATORS));
        GENERATOR_PACKAGES.put("XWingKeyPairGenerator", List.of(PQC + "xwing."));
        GENERATOR_PACKAGES.put("MayoKeyPairGenerator", List.of(PQC + "mayo."));
        GENERATOR_PACKAGES.put("SnovaKeyPairGenerator", List.of(PQC + "snova."));
        GENERATOR_PACKAGES.put("BIKEKeyPairGenerator", List.of(PQC + "bike."));
        GENERATOR_PACKAGES.put("CMCEKeyPairGenerator", List.of(PQC + "cmce.", GENERATORS));
        GENERATOR_PACKAGES.put("DilithiumKeyPairGenerator", List.of(PQC + "crystals.dilithium."));
        GENERATOR_PACKAGES.put("KyberKeyPairGenerator", List.of(PQC + "crystals.kyber."));
        GENERATOR_PACKAGES.put("FalconKeyPairGenerator", List.of(PQC + "falcon."));
        GENERATOR_PACKAGES.put("FrodoKeyPairGenerator", List.of(PQC + "frodo."));
        GENERATOR_PACKAGES.put("FrodoKEMKeyPairGenerator", List.of(GENERATORS));
        GENERATOR_PACKAGES.put("HQCKeyPairGenerator", List.of(PQC + "hqc."));
        GENERATOR_PACKAGES.put("HSSKeyPairGenerator", List.of(PQC + "lms.", GENERATORS));
        GENERATOR_PACKAGES.put("LMSKeyPairGenerator", List.of(PQC + "lms.", GENERATORS));
        GENERATOR_PACKAGES.put("NHKeyPairGenerator", List.of(PQC + "newhope."));
        GENERATOR_PACKAGES.put("NTRUKeyPairGenerator", List.of(PQC + "ntru."));
        GENERATOR_PACKAGES.put("NTRULPRimeKeyPairGenerator", List.of(PQC + "ntruprime."));
        GENERATOR_PACKAGES.put("SNTRUPrimeKeyPairGenerator", List.of(PQC + "ntruprime."));
        GENERATOR_PACKAGES.put("PicnicKeyPairGenerator", List.of(PQC + "picnic."));
        GENERATOR_PACKAGES.put("SABERKeyPairGenerator", List.of(PQC + "saber."));
        GENERATOR_PACKAGES.put("SPHINCS256KeyPairGenerator", List.of(PQC + "sphincs."));
        GENERATOR_PACKAGES.put("SPHINCSPlusKeyPairGenerator", List.of(PQC + "sphincsplus."));
        GENERATOR_PACKAGES.put("XMSSKeyPairGenerator", List.of(PQC + "xmss.", GENERATORS));
        GENERATOR_PACKAGES.put("XMSSMTKeyPairGenerator", List.of(PQC + "xmss.", GENERATORS));
        GENERATOR_PACKAGES.put("GeMSSKeyPairGenerator", List.of(PQC + "gemss.", LEGACY + "gemss."));
        GENERATOR_PACKAGES.put(
                "RainbowKeyPairGenerator",
                List.of(
                        PQC + "rainbow.",
                        LEGACY + "rainbow.",
                        "org.bouncycastle.pqc.legacy.rainbow."));
        GENERATOR_PACKAGES.put("GMSSKeyPairGenerator", List.of(LEGACY + "gmss."));
        GENERATOR_PACKAGES.put("QTESLAKeyPairGenerator", List.of(LEGACY + "qtesla."));
        GENERATOR_PACKAGES.put("NTRUEncryptionKeyPairGenerator", List.of(LEGACY + "ntru."));
        GENERATOR_PACKAGES.put("NTRUSigningKeyPairGenerator", List.of(LEGACY + "ntru."));
        GENERATOR_PACKAGES.put("McElieceKeyPairGenerator", List.of(LEGACY + "mceliece."));
        GENERATOR_PACKAGES.put("McElieceCCA2KeyPairGenerator", List.of(LEGACY + "mceliece."));
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return GENERATOR_PACKAGES.entrySet().stream()
                .map(entry -> constructor(entry.getKey(), entry.getValue()))
                .toList();
    }

    @Nonnull
    private static IDetectionRule<Tree> constructor(
            @Nonnull String generator, @Nonnull List<String> packages) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(
                        packages.stream().map(p -> p + generator).toArray(String[]::new))
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>(generator))
                .withAnyParameters()
                .buildForContext(new KeyContext(Map.of("kind", "KEY_PAIR_GENERATOR")))
                .inBundle(() -> "Bc")
                .withDependingDetectionRules(
                        RuleSets.rulesOf(BcAsymmetricCipherKeyPairGeneratorInit.class));
    }
}
