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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.mapper.model.CertificateExtensions.BasicConstraints;
import com.ibm.mapper.model.CertificateExtensions.KeyUsage;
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
        var usage = EnumSet.of(KeyUsage.KEY_CERT_SIGN);
        var purposes = new ArrayList<>(List.of("clientAuth"));
        var names = new ArrayList<>(List.of("DNS:example.org"));
        var extensions =
                CertificateExtensions.builder()
                        .basicConstraints(new BasicConstraints(true, 0))
                        .keyUsage(usage)
                        .extendedKeyUsage(purposes)
                        .subjectAlternativeNames(names)
                        .subjectKeyIdentifier("00ab")
                        .authorityKeyIdentifier("cdef")
                        .addExtension("1.2.3.4", "example");
        var fingerprint = new Sha256Fingerprint("ab".repeat(32));
        Certificate certificate =
                Certificate.builder(LOCATION)
                        .identity("different identity")
                        .serialNumber(BigInteger.valueOf(128))
                        .fingerprint(fingerprint)
                        .certificateFileExtension("crt")
                        .extensions(extensions.build())
                        .build();
        usage.clear();
        purposes.clear();
        names.clear();
        extensions.addExtension("later", "only in builder");

        Certificate copy = certificate.deepCopy();
        assertThat(copy.getSerialNumber()).contains(BigInteger.valueOf(128));
        assertThat(copy.getFingerprint()).contains(fingerprint);
        assertThat(copy.getCertificateFileExtension()).contains("crt");
        assertThat(copy.getCertificateFormat()).isEmpty();
        CertificateExtensions decoded = copy.getExtensions();
        assertThat(decoded.basicConstraints().ca()).isTrue();
        assertThat(decoded.basicConstraints().pathLength()).isZero();
        assertThat(decoded.keyUsage()).containsExactly(KeyUsage.KEY_CERT_SIGN);
        assertThat(decoded.extendedKeyUsage()).containsExactly("clientAuth");
        assertThat(decoded.subjectAlternativeNames()).containsExactly("DNS:example.org");
        assertThat(decoded.subjectKeyIdentifier()).isEqualTo("00AB");
        assertThat(decoded.authorityKeyIdentifier()).isEqualTo("CDEF");
        assertThat(decoded.additionalExtensions())
                .containsEntry("1.2.3.4", "example")
                .doesNotContainKey("later");
        assertThatThrownBy(() -> decoded.additionalExtensions().clear())
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void rejectsBlankExtensionNamesConflictingValuesAndAttemptsToBypassTypedFields() {
        assertThatIllegalArgumentException()
                .isThrownBy(
                        () -> CertificateExtensions.builder().addExtension(" ", "value").build());
        assertThatIllegalArgumentException()
                .isThrownBy(() ->
                        CertificateExtensions.builder().addExtension("keyUsage", "value").build());
        assertThatIllegalArgumentException()
                .isThrownBy(() ->
                        CertificateExtensions.builder()
                                .addExtension("1.2.3.4", "first")
                                .addExtension("1.2.3.4", "second")
                                .build());
    }

    @Test
    void rejectsMalformedDigestsAndInvalidPathLengths() {
        assertThatIllegalArgumentException().isThrownBy(() -> new Sha256Fingerprint("ab"));
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new Sha256Fingerprint("zz".repeat(32)));
        assertThatIllegalArgumentException().isThrownBy(() -> new BasicConstraints(false, 0));
        assertThatIllegalArgumentException().isThrownBy(() -> new BasicConstraints(true, -1));
    }

    @Test
    void givesEachBuiltCertificateItsOwnSubjectKeyAndSignatureAlgorithm() {
        PublicKey key = new PublicKey(LOCATION, "DER", new ECDSA(LOCATION));
        ECDSA signature = new ECDSA(LOCATION);
        Certificate.Builder builder =
                Certificate.builder(LOCATION).subjectPublicKey(key).signatureAlgorithm(signature);

        Certificate first = builder.build();
        Certificate second = builder.build();
        Certificate third = builder.build();
        assertThat(first.getSubjectPublicKey()).containsSame(key);
        assertThat(first.getSignatureAlgorithm()).containsSame(signature);
        PublicKey copiedKey = second.getSubjectPublicKey().orElseThrow();
        assertThat(copiedKey).isNotSameAs(key).isEqualTo(key);
        assertThat(copiedKey.getUuid()).isEqualTo(key.getUuid());
        assertThat(copiedKey).isNotSameAs(third.getSubjectPublicKey().orElseThrow());
        assertThat(second.getSignatureAlgorithm().orElseThrow())
                .isNotSameAs(signature)
                .isEqualTo(signature)
                .isNotSameAs(third.getSignatureAlgorithm().orElseThrow());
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
        assertThat(copy.getSerialNumber()).isEmpty();
        assertThat(copy.getCertificateFileExtension()).isEmpty();
        assertThat(copy.getFingerprint()).isEmpty();
        assertThat(copy.getExtensions()).isEqualTo(CertificateExtensions.EMPTY);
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
