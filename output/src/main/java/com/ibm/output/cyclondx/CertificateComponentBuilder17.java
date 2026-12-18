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
package com.ibm.output.cyclondx;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CertificateExtensions;
import com.ibm.mapper.model.CertificateExtensions.BasicConstraints;
import com.ibm.mapper.model.CertificateExtensions.KeyUsage;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.CertificateProperties17;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.Extension;
import com.ibm.output.cyclondx.builder.CertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.ICertificateComponentBuilder;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.evidence.Occurrence;

/**
 * Adds the certificate fields missing from Core 13.5.0 (#771). Both builders populate the same
 * properties object so the shared builder still owns the component, its identity and its evidence.
 */
final class CertificateComponentBuilder17 implements ICertificateComponentBuilder {
    // Common extension names in the 1.7 schema without a dedicated field in CertificateExtensions.
    private static final Set<String> ADDITIONAL_COMMON_EXTENSIONS =
            Set.of(
                    "authorityInformationAccess",
                    "certificatePolicies",
                    "crlDistributionPoints",
                    "signedCertificateTimestamp");

    @Nonnull private final CertificateProperties17 properties = new CertificateProperties17();

    @Nonnull
    private ICertificateComponentBuilder delegate = CertificateComponentBuilder.create(properties);

    @Nonnull
    @Override
    public ICertificateComponentBuilder certificate(@Nullable Certificate certificate) {
        delegate = delegate.certificate(certificate);
        if (certificate != null) {
            properties.serialNumber =
                    certificate
                            .getSerialNumber()
                            .map(CertificateComponentBuilder17::serialNumber)
                            .orElse(null);
            properties.fingerprint =
                    certificate.getFingerprint().map(CryptoProperties17MixIn::hash).orElse(null);
            properties.certificateFileExtension =
                    certificate.getCertificateFileExtension().orElse(null);
            properties.certificateExtensions = extensions(certificate.getExtensions());
        }
        return this;
    }

    @Nonnull
    @Override
    public ICertificateComponentBuilder occurrences(@Nullable Occurrence... occurrences) {
        delegate = delegate.occurrences(occurrences);
        return this;
    }

    @Nonnull
    @Override
    public Component build() {
        return delegate.build();
    }

    static void finish(
            @Nonnull CertificateProperties certificate,
            @Nonnull RelatedAssets17 links,
            @Nonnull List<String> issuerRefs) {
        links.add(certificate.getSubjectPublicKeyRef());
        links.add(certificate.getSignatureAlgorithmRef());
        // Distinct issuer certificates can share a public key.
        issuerRefs.forEach(ref -> links.add("issuer", ref));
        certificate.setRelatedCryptographicAssets(links.build());
    }

    /** OpenSSL prints two digits per octet, without the DER INTEGER's sign padding. */
    @Nonnull
    private static String serialNumber(@Nonnull BigInteger serial) {
        final String hex = serial.abs().toString(16).toUpperCase(Locale.ROOT);
        return (serial.signum() < 0 ? "-" : "") + (hex.length() % 2 == 0 ? hex : "0" + hex);
    }

    @Nonnull
    private static List<Extension> extensions(@Nonnull CertificateExtensions decoded) {
        final List<Extension> extensions = new ArrayList<>();
        final BasicConstraints constraints = decoded.basicConstraints();
        if (constraints != null) {
            String value = constraints.ca() ? "CA:TRUE" : "CA:FALSE";
            if (constraints.pathLength() != null) {
                value += ", pathlen:" + constraints.pathLength();
            }
            extensions.add(Extension.common("basicConstraints", value));
        }
        if (!decoded.keyUsage().isEmpty()) {
            final String usages =
                    decoded.keyUsage().stream()
                            .sorted()
                            .map(CertificateComponentBuilder17::keyUsageName)
                            .collect(Collectors.joining(", "));
            extensions.add(Extension.common("keyUsage", usages));
        }
        if (!decoded.extendedKeyUsage().isEmpty()) {
            extensions.add(
                    Extension.common(
                            "extendedKeyUsage", String.join(", ", decoded.extendedKeyUsage())));
        }
        if (!decoded.subjectAlternativeNames().isEmpty()) {
            extensions.add(
                    Extension.common(
                            "subjectAlternativeName",
                            String.join(", ", decoded.subjectAlternativeNames())));
        }
        if (decoded.subjectKeyIdentifier() != null) {
            extensions.add(
                    Extension.common("subjectKeyIdentifier", decoded.subjectKeyIdentifier()));
        }
        if (decoded.authorityKeyIdentifier() != null) {
            extensions.add(
                    Extension.common("authorityKeyIdentifier", decoded.authorityKeyIdentifier()));
        }
        decoded.additionalExtensions()
                .forEach((name, value) -> {
                    if (!ADDITIONAL_COMMON_EXTENSIONS.contains(name)) {
                        extensions.add(Extension.custom(name, value));
                    } else if (value != null) {
                        // Only the custom form allows a name without a value.
                        extensions.add(Extension.common(name, value));
                    }
                });
        return extensions;
    }

    @Nonnull
    private static String keyUsageName(@Nonnull KeyUsage usage) {
        return switch (usage) {
            case DIGITAL_SIGNATURE -> "digitalSignature";
            case NON_REPUDIATION -> "nonRepudiation";
            case KEY_ENCIPHERMENT -> "keyEncipherment";
            case DATA_ENCIPHERMENT -> "dataEncipherment";
            case KEY_AGREEMENT -> "keyAgreement";
            case KEY_CERT_SIGN -> "keyCertSign";
            case CRL_SIGN -> "cRLSign";
            case ENCIPHER_ONLY -> "encipherOnly";
            case DECIPHER_ONLY -> "decipherOnly";
        };
    }
}
