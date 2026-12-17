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
package com.ibm.mapper.model;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.utils.DetectionLocation;
import java.math.BigInteger;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import org.junit.jupiter.api.Test;

class CertificateTest {
    private static final DetectionLocation LOCATION =
            new DetectionLocation("certificates/leaf.der");

    @Test
    void keepsOccurrenceUuidsSeparateFromCertificateIdentity() {
        String fingerprint = "ab".repeat(32);
        DetectionLocation bundle = new DetectionLocation("bundle.pem");
        Certificate first =
                new Certificate(LOCATION, fingerprint, null, null, null, null, null, null, null);
        Certificate second =
                new Certificate(bundle, fingerprint, null, null, null, null, null, null, null);

        assertThat(first).isNotEqualTo(second);
        assertThat(first.getUuid()).isNotEqualTo(second.getUuid());
        assertThat(first.deepCopy().getIdentity()).contains(fingerprint);
        assertThat(second.getIdentity()).isEqualTo(first.getIdentity());
    }

    @Test
    void retainsDecodedValuesForRulesWithoutSharingTheCallersCollections() {
        var usage = EnumSet.of(CertificateMetadata.KeyUsage.KEY_CERT_SIGN);
        var purposes = new ArrayList<>(List.of("clientAuth"));
        var names = new ArrayList<>(List.of("DNS:example.org"));
        var metadata =
                new CertificateMetadata(
                        BigInteger.valueOf(128),
                        new Sha256Fingerprint("ab".repeat(32)),
                        "crt",
                        new CertificateMetadata.BasicConstraints(true, 0),
                        usage,
                        purposes,
                        names,
                        "00ab",
                        "cdef");
        Certificate certificate =
                new Certificate(
                        LOCATION,
                        "different identity",
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        null,
                        metadata);
        usage.clear();
        purposes.clear();
        names.clear();

        CertificateMetadata copy = certificate.deepCopy().getMetadata();
        assertThat(copy.basicConstraints().ca()).isTrue();
        assertThat(copy.basicConstraints().pathLength()).isZero();
        assertThat(copy.keyUsage()).containsExactly(CertificateMetadata.KeyUsage.KEY_CERT_SIGN);
        assertThat(copy.extendedKeyUsage()).containsExactly("clientAuth");
        assertThat(copy.subjectAlternativeNames()).containsExactly("DNS:example.org");
        assertThat(copy.subjectKeyIdentifier()).isEqualTo("00AB");
        assertThat(copy.authorityKeyIdentifier()).isEqualTo("CDEF");
        assertThat(certificate.getCertificateFormat()).isEmpty();
    }

    @Test
    void rejectsMalformedDigestsAndInvalidPathLengths() {
        assertThatIllegalArgumentException().isThrownBy(() -> new Sha256Fingerprint("ab"));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new Sha256Fingerprint("zz".repeat(32)));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new CertificateMetadata.BasicConstraints(false, 0));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new CertificateMetadata.BasicConstraints(true, -1));
    }

    @Test
    void copiesIssuerReferencesWithoutTraversingThemOrSharingTheSet() {
        Certificate first =
                new Certificate(LOCATION, "first", null, null, null, null, null, null, null);
        Certificate second =
                new Certificate(LOCATION, "second", null, null, null, null, null, null, null);
        first.put(first);
        first.put(second);
        second.addIssuer(first);

        assertThat(first.hasChildren()).isFalse();
        assertThat(first.deepCopy().getIssuers()).containsExactly(first, second);

        Certificate copy = second.deepCopy();
        assertThat(copy.getIssuers()).singleElement().isSameAs(first);
        copy.addIssuer(second);
        assertThat(copy.getIssuers()).containsExactly(first, second);
        assertThat(second.getIssuers()).containsExactly(first);
    }

    @Test
    void copiesMetadataIdentityAndBothRelationshipSubtrees() {
        // Use signatures in both trees to exercise the same node kind in different roles.
        PublicKey key = new PublicKey(LOCATION, "DER", new ECDSA(LOCATION));
        RSA signature = new RSA(Signature.class, LOCATION);
        signature.put(new SHA2(256, LOCATION));
        Instant before = Instant.parse("2026-01-01T00:00:00Z");
        Instant after = Instant.parse("2027-01-01T00:00:00Z");
        Certificate original =
                new Certificate(
                        LOCATION,
                        null,
                        "CN=Subject",
                        "CN=Issuer",
                        before,
                        after,
                        "DER",
                        key,
                        signature);
        Certificate copy = original.deepCopy();

        // Copies preserve the occurrence and identity, including the subject key's identity.
        assertThat(copy).isEqualTo(original).hasSameHashCodeAs(original).isNotSameAs(original);
        assertThat(copy.getUuid()).isEqualTo(original.getUuid());
        assertThat(copy.asString()).isEqualTo(original.asString());
        assertThat(copy.getDetectionContext()).isEqualTo(LOCATION);
        assertThat(copy.getSubjectName()).contains("CN=Subject");
        assertThat(copy.getIssuerName()).contains("CN=Issuer");
        assertThat(copy.getNotValidBefore()).contains(before);
        assertThat(copy.getNotValidAfter()).contains(after);
        assertThat(copy.getCertificateFormat()).contains("DER");
        assertThat(copy.getSubjectPublicKey().orElseThrow().getUuid()).isEqualTo(key.getUuid());
        assertThat(copy.getKind()).isEqualTo(Certificate.class);
        assertThat(copy.getOrigin()).isEqualTo(NodeOrigin.DETECTED);
        assertThat(copy.getLibrary()).isEmpty();

        // Neither relationship shares its mutable node tree with the original.
        PublicKey copiedKey = copy.getSubjectPublicKey().orElseThrow();
        Algorithm copiedSignature = copy.getSignatureAlgorithm().orElseThrow();
        assertThat(copiedKey).isNotSameAs(key);
        assertThat(copiedKey.hasChildOfType(Signature.class).orElseThrow())
                .isNotSameAs(key.hasChildOfType(Signature.class).orElseThrow());
        assertThat(copiedSignature).isNotSameAs(signature);
        assertThat(copiedSignature.hasChildOfType(MessageDigest.class).orElseThrow())
                .isNotSameAs(signature.hasChildOfType(MessageDigest.class).orElseThrow());
        copiedKey.getChildren().clear();
        copiedSignature.getChildren().clear();
        copy.removeChildOfType(PublicKey.class);
        assertThat(key.getChildren()).hasSize(1);
        assertThat(signature.hasChildOfType(MessageDigest.class)).isPresent();
        assertThat(original.getSubjectPublicKey()).contains(key);
        assertThat(copy.getSubjectPublicKey()).isEmpty();
    }

    @Test
    void keepsMissingValuesAbsentAndSeparateCertificatesDistinct() {
        // A detector can report partial evidence without inventing a key or an algorithm.
        Certificate first =
                new Certificate(LOCATION, null, null, null, null, null, null, null, null);
        Certificate second =
                new Certificate(LOCATION, null, null, null, null, null, null, null, null);
        Certificate copy = first.deepCopy();

        // Only a copy shares identity; identical file paths cannot merge unrelated certificates.
        assertThat(first).isNotEqualTo(second);
        assertThat(first.getUuid()).isNotEqualTo(second.getUuid());
        assertThat(copy).isEqualTo(first);
        assertThat(copy.getIdentity()).isEmpty();
        assertThat(copy.getSubjectName()).isEmpty();
        assertThat(copy.getIssuerName()).isEmpty();
        assertThat(copy.getNotValidBefore()).isEmpty();
        assertThat(copy.getNotValidAfter()).isEmpty();
        assertThat(copy.getCertificateFormat()).isEmpty();
        assertThat(copy.getMetadata().basicConstraints()).isNull();
        assertThat(copy.getMetadata().fingerprint()).isNull();
        assertThat(copy.getSubjectPublicKey()).isEmpty();
        assertThat(copy.getSignatureAlgorithm()).isEmpty();
        assertThat(copy.hasChildren()).isFalse();
    }

    @Test
    void retainsTheSpecificIssuerSignatureKindWhenCopied() {
        RSAssaPSS pss = new RSAssaPSS(LOCATION);
        Certificate certificate =
                new Certificate(LOCATION, null, null, null, null, null, "PEM", null, pss);
        assertThat(certificate.getSignatureAlgorithm().orElseThrow()).isSameAs(pss);

        Certificate copy = certificate.deepCopy();
        Algorithm signature = copy.getSignatureAlgorithm().orElseThrow();
        assertThat(signature).isInstanceOf(RSAssaPSS.class).isNotSameAs(pss);
        assertThat(signature.getKind()).isEqualTo(ProbabilisticSignatureScheme.class);

        RSA replacement = new RSA(Signature.class, LOCATION);
        copy.put(replacement);
        assertThat(copy.getSignatureAlgorithm().orElseThrow()).isSameAs(replacement);
        assertThat(copy.hasChildOfType(ProbabilisticSignatureScheme.class)).isEmpty();
    }

    @Test
    void rejectsAnEncryptionAlgorithmAsTheIssuerSignature() {
        assertThatIllegalArgumentException()
                .isThrownBy(() ->
                        new Certificate(
                                LOCATION,
                                null,
                                null,
                                null,
                                null,
                                null,
                                null,
                                null,
                                new RSA(LOCATION)))
                .withMessage("The issuer algorithm must be a signature");
    }
}
