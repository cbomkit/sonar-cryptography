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
package com.ibm.enricher.algorithm;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.enricher.TestBase;
import com.ibm.mapper.mapper.asn1.Asn1SignatureMapper;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class SignatureEnricherTest extends TestBase {

    @Test
    void shaAndDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final DSA dsa = new DSA(testDetectionLocation);
        dsa.put(new SHA2(384, testDetectionLocation));
        this.logBefore(dsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(dsa);
        this.logAfter(enriched);

        assertThat(dsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(dsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.3");
    }

    @Test
    void shaAndECDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final ECDSA ecdsa = new ECDSA(testDetectionLocation);
        ecdsa.put(new SHA3(384, testDetectionLocation));
        this.logBefore(ecdsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(ecdsa);
        this.logAfter(enriched);

        assertThat(ecdsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(ecdsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.11");
    }

    @Test
    void shaAndRSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final RSA rsa = new RSA(Signature.class, testDetectionLocation);
        rsa.put(new SHA2(224, new SHA2(512, testDetectionLocation), testDetectionLocation));
        this.logBefore(rsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(rsa);
        this.logAfter(enriched);

        assertThat(rsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(rsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("1.2.840.113549.1.1.15");
    }

    @Test
    void shaAndMLDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final HashMLDSA mldsa = new HashMLDSA(44, new SHA2(512, testDetectionLocation));
        this.logBefore(mldsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(mldsa);
        this.logAfter(enriched);

        assertThat(mldsa.asString()).isEqualTo("HashML-DSA-44-SHA-512");
        assertThat(mldsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(mldsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.32");
    }

    @ParameterizedTest
    @ValueSource(strings = {"1.2.840.113549.1.1.15", "1.2.840.113549.1.1.16"})
    void preservesTheRsaOidForEachTruncatedSha512Variant(String oid) {
        // RFC 8017 assigns separate signature identifiers to SHA-512/224 and SHA-512/256.
        var signature =
                new Asn1SignatureMapper()
                        .parse(oid, new DetectionLocation("certificate.pem"))
                        .orElseThrow();
        var enriched = new SignatureEnricher().enrich(signature);
        assertThat(enriched.hasChildOfType(Oid.class)).map(INode::asString).contains(oid);
    }

    @Test
    void mlDsa() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        for (int[] setAndArc : new int[][] {{44, 17}, {65, 18}, {87, 19}}) {
            final MLDSA pure = new MLDSA(setAndArc[0], testDetectionLocation);
            signatureEnricher.enrich(pure);
            assertThat(pure.asString()).isEqualTo("ML-DSA-" + setAndArc[0]);
            assertThat(pure.hasChildOfType(MessageDigest.class)).isEmpty();
            assertThat(pure.hasChildOfType(Oid.class).get().asString())
                    .isEqualTo("2.16.840.1.101.3.4.3." + setAndArc[1]);
        }

        // a digest under pure ML-DSA is part of neither the name nor the OID
        final MLDSA digested = new MLDSA(44, testDetectionLocation);
        digested.put(new SHA2(512, testDetectionLocation));
        signatureEnricher.enrich(digested);
        assertThat(digested.asString()).isEqualTo("ML-DSA-44");
        assertThat(digested.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.17");
    }

    @Test
    void hashMlDsaWithPureParameterSetGetsSha512() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        for (int[] setAndArc : new int[][] {{44, 32}, {65, 33}, {87, 34}}) {
            final HashMLDSA hashMlDsa = new HashMLDSA(setAndArc[0], testDetectionLocation);
            signatureEnricher.enrich(hashMlDsa);
            assertThat(hashMlDsa.asString()).isEqualTo("HashML-DSA-" + setAndArc[0] + "-SHA-512");
            final INode digest = hashMlDsa.hasChildOfType(MessageDigest.class).orElseThrow();
            assertThat(digest.asString()).isEqualTo("SHA-512");
            assertThat(digest.getOrigin()).isEqualTo(NodeOrigin.ENRICHED);
            assertThat(hashMlDsa.hasChildOfType(Oid.class).get().asString())
                    .isEqualTo("2.16.840.1.101.3.4.3." + setAndArc[1]);
        }
    }

    @Test
    void hashMlDsaWithoutKnownParameterSetOrDigestGetsNoOid() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final HashMLDSA generic = new HashMLDSA(testDetectionLocation);
        signatureEnricher.enrich(generic);
        assertThat(generic.asString()).isEqualTo("HashML-DSA");
        assertThat(generic.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(generic.hasChildOfType(Oid.class)).isEmpty();

        // FIPS 204 assigns HashML-DSA OIDs to SHA-512 only
        final HashMLDSA sha256 = new HashMLDSA(65, new SHA2(256, testDetectionLocation));
        signatureEnricher.enrich(sha256);
        assertThat(sha256.asString()).isEqualTo("HashML-DSA-65-SHA-256");
        assertThat(sha256.hasChildOfType(Oid.class)).isEmpty();

        // an unknown parameter set gets no OID either, not even the pure ML-DSA base arc
        final HashMLDSA unknownSet = new HashMLDSA(testDetectionLocation);
        unknownSet.put(new ParameterSetIdentifier("99", testDetectionLocation));
        signatureEnricher.enrich(unknownSet);
        assertThat(unknownSet.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(unknownSet.hasChildOfType(Oid.class)).isEmpty();
    }

    @Test
    void slhDsa() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final SPHINCSPlus sha2 = new SPHINCSPlus("SHA2-128s", testDetectionLocation);
        signatureEnricher.enrich(sha2);
        assertThat(sha2.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.20");

        final SPHINCSPlus shake = new SPHINCSPlus("SHAKE-256f", testDetectionLocation);
        signatureEnricher.enrich(shake);
        assertThat(shake.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.31");
    }

    @Test
    void hashSlhDsa() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final HashSLHDSA sha2 = new HashSLHDSA("SHA2-128f", testDetectionLocation);
        sha2.put(new SHA2(256, testDetectionLocation));
        signatureEnricher.enrich(sha2);
        assertThat(sha2.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.36");

        final HashSLHDSA shake = new HashSLHDSA("SHAKE-192s", testDetectionLocation);
        shake.put(new SHAKE(256, testDetectionLocation));
        signatureEnricher.enrich(shake);
        assertThat(shake.asString()).isEqualTo("HashSLH-DSA-SHAKE-192s-SHAKE256");
        assertThat(shake.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.43");
    }

    @Test
    void hashSlhDsaWithPureParameterSetGetsThePairedDigest() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final HashSLHDSA sha2 = new HashSLHDSA("SHA2-128s", testDetectionLocation);
        signatureEnricher.enrich(sha2);
        assertThat(sha2.asString()).isEqualTo("HashSLH-DSA-SHA2-128s-SHA-256");
        assertThat(sha2.hasChildOfType(MessageDigest.class).map(INode::asString))
                .contains("SHA-256");
        // the code names no digest, so the paired one is marked as enriched
        assertThat(sha2.hasChildOfType(MessageDigest.class).map(INode::getOrigin))
                .contains(NodeOrigin.ENRICHED);
        assertThat(sha2.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.35");

        final HashSLHDSA sha2Large = new HashSLHDSA("SHA2-192f", testDetectionLocation);
        signatureEnricher.enrich(sha2Large);
        assertThat(sha2Large.asString()).isEqualTo("HashSLH-DSA-SHA2-192f-SHA-512");
        assertThat(sha2Large.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.38");

        final HashSLHDSA shake = new HashSLHDSA("SHAKE-128f", testDetectionLocation);
        signatureEnricher.enrich(shake);
        assertThat(shake.asString()).isEqualTo("HashSLH-DSA-SHAKE-128f-SHAKE128");
        assertThat(shake.hasChildOfType(ExtendableOutputFunction.class).map(INode::asString))
                .contains("SHAKE128");
        assertThat(shake.hasChildOfType(ExtendableOutputFunction.class).map(INode::getOrigin))
                .contains(NodeOrigin.ENRICHED);
        assertThat(shake.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(shake.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.42");

        final HashSLHDSA shakeLarge = new HashSLHDSA("SHAKE-256f", testDetectionLocation);
        signatureEnricher.enrich(shakeLarge);
        assertThat(shakeLarge.asString()).isEqualTo("HashSLH-DSA-SHAKE-256f-SHAKE256");
        assertThat(shakeLarge.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.46");
    }

    @Test
    void digestUnderPureSlhDsaKeepsThePureOid() {
        // DigestingMessageSigner hashes the message, then signs with pure SLH-DSA
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SPHINCSPlus slhDsa = new SPHINCSPlus("SHA2-128s", testDetectionLocation);
        slhDsa.put(new SHA2(256, testDetectionLocation));
        new SignatureEnricher().enrich(slhDsa);
        assertThat(slhDsa.asString()).isEqualTo("SLH-DSA-SHA2-128s");
        assertThat(slhDsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.20");
    }

    @Test
    void slhDsaWithoutKnownParameterSetGetsNoOid() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "bcprov");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final SPHINCSPlus generic = new SPHINCSPlus(testDetectionLocation);
        signatureEnricher.enrich(generic);
        assertThat(generic.hasChildOfType(Oid.class)).isEmpty();

        // pre-hash without a parameter set: no digest can be paired, so none is added
        final HashSLHDSA genericHash = new HashSLHDSA(testDetectionLocation);
        signatureEnricher.enrich(genericHash);
        assertThat(genericHash.asString()).isEqualTo("HashSLH-DSA");
        assertThat(genericHash.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(genericHash.hasChildOfType(ExtendableOutputFunction.class)).isEmpty();
        assertThat(genericHash.hasChildOfType(Oid.class)).isEmpty();

        // FIPS 205 pairs SHA2-128 parameter sets with SHA-256 only
        final HashSLHDSA mismatched = new HashSLHDSA("SHA2-128s", testDetectionLocation);
        mismatched.put(new SHA2(512, testDetectionLocation));
        signatureEnricher.enrich(mismatched);
        assertThat(mismatched.asString()).isEqualTo("HashSLH-DSA-SHA2-128s-SHA-512");
        assertThat(mismatched.hasChildOfType(Oid.class)).isEmpty();
    }
}
