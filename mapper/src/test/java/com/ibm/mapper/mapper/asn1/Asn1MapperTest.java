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
package com.ibm.mapper.mapper.asn1;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.MGF1;
import com.ibm.mapper.model.algorithms.RIPEMD;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SM3;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class Asn1MapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("example.p7s", 3, 7);
    private static final String SHA256 = "2.16.840.1.101.3.4.2.1";
    private static final String SHA512 = "2.16.840.1.101.3.4.2.3";
    private static final String PSS = "1.2.840.113549.1.1.10";
    private static final String MGF1_OID = "1.2.840.113549.1.1.8";
    private static final String EC = "1.2.840.10045.2.1";
    private static final String P256 = "1.2.840.10045.3.1.7";
    private final Asn1KeyMapper keys = new Asn1KeyMapper();
    private final Asn1CurveMapper curves = new Asn1CurveMapper();
    private final Asn1DigestMapper digests = new Asn1DigestMapper();
    private final Asn1SignatureMapper signatures = new Asn1SignatureMapper();

    @Test
    void mapsTypedDigestsWithoutProviderNames() {
        // SHA-512/256 and SHA-256 have the same output size but different identifiers.
        String truncatedOid = "2.16.840.1.101.3.4.2.6";
        Algorithm truncated = digests.parse(truncatedOid, LOCATION).orElseThrow();
        assertThat(truncated).isInstanceOf(SHA2.class);
        assertThat(truncated.asString()).isEqualTo("SHA-512/256");
        assertThat(truncated.hasChildOfType(MessageDigest.class))
                .map(INode::asString)
                .contains("SHA-512");
        assertIdentifier(truncated, truncatedOid);

        // SHAKE retains its extendable-output kind when used as a CMS digest.
        String shakeOid = "2.16.840.1.101.3.4.2.12";
        Algorithm shake = digests.parse(shakeOid, LOCATION).orElseThrow();
        assertThat(shake).isInstanceOf(SHAKE.class);
        assertThat(shake.getKind()).isEqualTo(ExtendableOutputFunction.class);
        assertThat(shake.asString()).isEqualTo("SHAKE256");
        assertIdentifier(shake, shakeOid);
        assertThat(DigestMaterial.builder(LOCATION).algorithm(shake).build().getAlgorithm())
                .contains(shake);

        // SM3 has its own digest node.
        String sm3Oid = "1.2.156.10197.1.401";
        Algorithm sm3 = digests.parse(sm3Oid, LOCATION).orElseThrow();
        assertThat(sm3).isInstanceOf(SM3.class);
        assertThat(sm3.getKind()).isEqualTo(MessageDigest.class);
        assertIdentifier(sm3, sm3Oid);
    }

    @Test
    void keepsTheRsaSignatureAndRipemdIdentifiersOnTheirOwnNodes() {
        // The signature retains the combined OID instead of the RSA key OID.
        String oid = "1.3.36.3.3.1.2";
        Algorithm signature = signatures.parse(oid, LOCATION).orElseThrow();
        assertThat(signature).isInstanceOf(RSA.class);
        assertThat(signature.getKind()).isEqualTo(Signature.class);
        assertThat(signature.asString()).isEqualTo("RSA-PKCS1-1.5-RIPEMD-160");
        assertIdentifier(signature, oid);

        // A combined OID fixes the digest even when no separate digest field was supplied.
        MessageDigest digest = ((RSA) signature).getDigest().orElseThrow();
        assertThat(digest).isInstanceOf(RIPEMD.class);
        assertIdentifier(digest, "1.3.36.3.2.1");
    }

    @Test
    void sm2SignatureRetainsTheSm3Digest() {
        Algorithm signature = signatures.parse("1.2.156.10197.1.501", LOCATION).orElseThrow();
        assertThat(signature.asString()).isEqualTo("SM2");
        assertThat(signature.hasChildOfType(MessageDigest.class)).get().isInstanceOf(SM3.class);
        assertIdentifier(signature, "1.2.156.10197.1.501");
    }

    @ParameterizedTest
    @CsvSource({
        "1.2.840.113549.1.1.11, RSA-PKCS1-1.5-SHA-256",
        "1.2.840.113549.1.1.16, RSA-PKCS1-1.5-SHA-512/256",
        "1.2.840.10045.4.3.2, ECDSA-SHA-256",
        "1.2.840.10045.4.3.4, ECDSA-SHA-512",
        "2.16.840.1.101.3.4.3.2, DSA-SHA-256",
        "2.16.840.1.101.3.4.3.11, ECDSA-SHA3-384",
        "2.16.840.1.101.3.4.3.16, RSA-PKCS1-1.5-SHA3-512"
    })
    void combinedSignatureOidsIgnoreUnrelatedParameters(String oid, String name) {
        Algorithm signature = signatures.map(oid, SHA512, LOCATION).node().orElseThrow();
        assertThat(signature.asString()).isEqualTo(name);
        assertThat(signature.getKind()).isEqualTo(Signature.class);
        assertIdentifier(signature, oid);
        assertThat(keys.parse(oid, LOCATION)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "1.3.101.112, Ed25519",
        "1.3.101.113, Ed448",
        "2.16.840.1.101.3.4.3.17, ML-DSA-44",
        "2.16.840.1.101.3.4.3.19, ML-DSA-87",
        "2.16.840.1.101.3.4.3.20, SLH-DSA-SHA2-128s",
        "2.16.840.1.101.3.4.3.31, SLH-DSA-SHAKE-256f",
        "2.16.840.1.101.3.4.3.32, HashML-DSA-44-SHA-512",
        "2.16.840.1.101.3.4.3.46, HashSLH-DSA-SHAKE-256f-SHAKE256"
    })
    void resolvesSharedIdentifiersInBothRoles(String oid, String name) {
        for (var mapper : List.of(keys, signatures)) {
            Algorithm node = mapper.parse(oid, LOCATION).orElseThrow();
            assertThat(node.asString()).isEqualTo(name);
            assertThat(node.getKind()).isEqualTo(Signature.class);
            assertIdentifier(node, oid);
        }
    }

    @ParameterizedTest
    @CsvSource({
        "1.2.840.10040.4.1, DSA",
        "1.2.840.10046.2.1, FFDH",
        "1.2.840.113549.1.3.1, FFDH",
        "1.3.132.1.12, ECDH",
        "2.5.8.1.1, RSA",
        "1.3.101.110, x25519",
        "2.16.840.1.101.3.4.4.2, ML-KEM-768"
    })
    void keyIdentifiersCannotBecomeSignatures(String oid, String name) {
        Algorithm key = keys.parse(oid, LOCATION).orElseThrow();
        assertThat(key.asString()).isEqualTo(name);
        assertIdentifier(key, oid);
        assertThat(signatures.parse(oid, LOCATION)).isEmpty();
        assertThat(signatures.mapCms(oid, SHA256, LOCATION).node()).isEmpty();
    }

    @Test
    void rsaEncryptionNamesASignatureOnlyInCms() {
        // In X.509 this OID identifies the subject key.
        String oid = "1.2.840.113549.1.1.1";
        assertThat(keys.parse(oid, LOCATION).orElseThrow().getKind())
                .isEqualTo(PublicKeyEncryption.class);
        assertThat(signatures.parse(oid, LOCATION)).isEmpty();

        // SignerInfo can carry an independent digest without naming it in the RSA identifier.
        Algorithm cms = signatures.mapCms(oid, null, LOCATION).node().orElseThrow();
        assertThat(cms.asString()).isEqualTo("RSA-PKCS1-1.5");
        assertThat(cms.hasChildOfType(MessageDigest.class)).isEmpty();
        assertIdentifier(cms, oid);
    }

    @Test
    void keepsTheNamedCurveOidSeparateFromTheKeyOid() {
        // The key keeps id-ecPublicKey even when the curve is known.
        Algorithm key = keys.map(EC, P256, LOCATION).node().orElseThrow();
        assertThat(key).isInstanceOf(EllipticCurveAlgorithm.class);
        assertThat(key.asString()).isEqualTo("EC-secp256r1");
        assertIdentifier(key, EC);

        // The same registry resolves standalone and nested curve identifiers.
        EllipticCurve curve = curves.parse(P256, LOCATION).orElseThrow();
        assertThat(curve).isInstanceOf(Secp256r1.class);
        assertThat(key.hasChildOfType(EllipticCurve.class)).contains(curve);
        assertIdentifier(
                (EllipticCurve) key.hasChildOfType(EllipticCurve.class).orElseThrow(), P256);
        assertThat(signatures.map(EC, P256, LOCATION).node()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "1.3.14.3.2.26, SHA-1",
        "2.16.840.1.101.3.4.2.1, SHA-256",
        "2.16.840.1.101.3.4.2.3, SHA-512",
        "2.16.840.1.101.3.4.2.12, SHAKE256"
    })
    void pssParametersIdentifyTheHashForSignaturesAndRestrictedKeys(String oid, String name) {
        for (var mapping :
                List.of(keys.map(PSS, oid, LOCATION), signatures.map(PSS, oid, LOCATION))) {
            Algorithm pss = mapping.node().orElseThrow();
            assertThat(pss).isInstanceOf(RSAssaPSS.class);
            assertThat(pss.getKind()).isEqualTo(ProbabilisticSignatureScheme.class);
            assertThat(pss.asString()).isEqualTo("RSA-PSS-" + name);
            assertIdentifier(pss, PSS);
            assertIdentifier(((RSAssaPSS) pss).getDigest().orElseThrow(), oid);
        }
    }

    @Test
    void keepsTheMaskHashUnderMgf1EvenWhenThePssHashIsMissing() {
        // Each identifier belongs to its own node.
        var mask = signatures.mapMaskGenAlgorithm(MGF1_OID, SHA512, LOCATION).node().orElseThrow();
        assertThat(mask).isInstanceOf(MGF1.class);
        assertIdentifier(mask, MGF1_OID);
        assertIdentifier(
                (MessageDigest) mask.hasChildOfType(MessageDigest.class).orElseThrow(), SHA512);

        // The nested digest cannot fill in the missing signature hash.
        var pss = keys.parse(PSS, LOCATION).orElseThrow();
        pss.put(mask);
        assertThat(pss.asString()).isEqualTo("RSA-PSS-MGF1");
        assertThat(pss.hasChildOfType(MessageDigest.class)).isEmpty();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"1.2.3.999", "1..2", "MGF1"})
    void preservesUnknownMaskIdentifiersWithoutGuessing(String oid) {
        // A digest alone cannot identify the mask generation function.
        var unknown = signatures.mapMaskGenAlgorithm(oid, SHA512, LOCATION);
        assertThat(unknown.oid()).isEqualTo(oid);
        assertThat(unknown.parameterOid()).isEqualTo(SHA512);
        assertThat(unknown.node()).isEmpty();

        // A recognized mask remains useful with an unreadable digest.
        var known = signatures.mapMaskGenAlgorithm(MGF1_OID, oid, LOCATION);
        assertThat(known.parameterOid()).isEqualTo(oid);
        var mask = known.node().orElseThrow();
        assertThat(mask.asString()).isEqualTo("MGF1");
        assertThat(mask.getChildren().keySet()).containsExactly(Oid.class);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"1.2.3.999", "1..2", "SHA256", "SECP256R1", "OID.1.2.840.10045.3.1.7"})
    void unresolvedParametersLeaveTheKnownAlgorithmGeneric(String parameter) {
        // An unrecognized curve cannot replace id-ecPublicKey.
        var ec = keys.map(EC, parameter, LOCATION);
        assertThat(ec.parameterOid()).isEqualTo(parameter);
        Algorithm key = ec.node().orElseThrow();
        assertThat(key.asString()).isEqualTo("EC");
        assertThat(key.hasChildOfType(EllipticCurve.class)).isEmpty();
        assertIdentifier(key, EC);

        // Absent or unreadable PSS parameters do not establish even a default hash.
        var pss = signatures.map(PSS, parameter, LOCATION);
        assertThat(pss.parameterOid()).isEqualTo(parameter);
        Algorithm signature = pss.node().orElseThrow();
        assertThat(signature.asString()).isEqualTo("RSA-PSS");
        assertThat(signature.getChildren().keySet()).containsExactly(Oid.class);
        assertIdentifier(signature, PSS);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                "2.16.840.1.101.3.4.3.47",
                "1.2.3.999",
                "1..2",
                "SHA256withRSA",
                "RSA",
                "P-256"
            })
    void unsupportedIdentifiersRemainAvailableWithoutATypedNode(String oid) {
        for (var mapper : List.of(keys, curves, signatures, digests)) {
            var mapping = mapper.map(oid, LOCATION);
            assertThat(mapping.oid()).isEqualTo(oid);
            assertThat(mapping.node()).isEmpty();
        }
        assertThat(keys.map(oid, P256, LOCATION).node()).isEmpty();
        assertThat(signatures.map(oid, SHA256, LOCATION).node()).isEmpty();
    }

    private static void assertIdentifier(ILocatedNode node, String expectedOid) {
        assertThat(node.getDetectionContext()).isSameAs(LOCATION);
        Oid oid = (Oid) node.hasChildOfType(Oid.class).orElseThrow();
        assertThat(oid.getValue()).isEqualTo(expectedOid);
        assertThat(oid.getDetectionContext()).isSameAs(LOCATION);
    }
}
