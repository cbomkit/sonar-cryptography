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

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CertificateExtensions;
import com.ibm.mapper.model.CertificateExtensions.BasicConstraints;
import com.ibm.mapper.model.CertificateExtensions.KeyUsage;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.CertificateProperties17;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.Extension;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.RelatedCryptoMaterialProperties17;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CipherSuite;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptographicAsset;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.ProtocolType;
import org.cyclonedx.model.component.evidence.Occurrence;

/**
 * CycloneDX 1.7 adds registry identifiers and typed relationships. Keep the corresponding 1.6
 * fields for consumers that still read them, including free-text curves outside the registry.
 */
final class CBOMMapping17 extends CBOMMapping {
    // Common extension names in the 1.7 schema without a dedicated field in CertificateExtensions.
    private static final Set<String> ADDITIONAL_COMMON_EXTENSIONS =
            Set.of(
                    "authorityInformationAccess",
                    "certificatePolicies",
                    "crlDistributionPoints",
                    "signedCertificateTimestamp");

    @Nonnull
    @Override
    Component buildAlgorithm(@Nonnull Algorithm node, @Nonnull Occurrence occurrence) {
        final Component component = super.buildAlgorithm(node, occurrence);
        final AlgorithmProperties properties =
                component.getCryptoProperties().getAlgorithmProperties();
        if (node.is(KeyWrap.class)) {
            properties.setPrimitive(Primitive.KEY_WRAP);
        }
        final String curve = CryptographyRegistry.curve(properties.getCurve());
        properties.setEllipticCurve(curve);
        properties.setAlgorithmFamily(
                CryptographyRegistry.family(
                        node, curve, properties.getPadding(), properties.getCryptoFunctions()));
        return component;
    }

    @Nonnull
    @Override
    Component buildProtocol(
            @Nonnull Protocol node,
            @Nonnull Occurrence occurrence,
            @Nonnull BiFunction<String, Algorithm, String> addAlgorithm) {
        final Component component = super.buildProtocol(node, occurrence, addAlgorithm);
        final ProtocolProperties properties =
                component.getCryptoProperties().getProtocolProperties();
        // Some scanners supply the negotiated DTLS version as part of the protocol name.
        final String name = node.getType().toLowerCase(Locale.ROOT);
        switch (name) {
            case "dtls", "dtlsv1.0", "dtlsv1.2", "dtlsv1.3" -> {
                properties.setType(ProtocolType.DTLS);
                if (properties.getVersion() == null && name.startsWith("dtlsv")) {
                    properties.setVersion(name.substring("dtlsv".length()));
                }
            }
            case "quic" -> properties.setType(ProtocolType.QUIC);
            case "eap-aka" -> properties.setType(ProtocolType.EAP_AKA);
            case "eap-aka-prime" -> properties.setType(ProtocolType.EAP_AKA_PRIME);
            case "prins" -> properties.setType(ProtocolType.PRINS);
            case "5g-aka" -> properties.setType(ProtocolType.FIVE_G_AKA);
        }
        return component;
    }

    @Nonnull
    @Override
    CertificateProperties certificateProperties(@Nonnull Certificate node) {
        final CertificateProperties17 properties = new CertificateProperties17();
        properties.serialNumber =
                node.getSerialNumber().map(CBOMMapping17::serialNumber).orElse(null);
        properties.fingerprint = node.getFingerprint().map(CBOMMapping17::hash).orElse(null);
        properties.certificateFileExtension = node.getCertificateFileExtension().orElse(null);
        properties.certificateExtensions = extensions(node.getExtensions());
        return properties;
    }

    @Nonnull
    @Override
    RelatedCryptoMaterialProperties materialProperties(@Nonnull ILocatedNode node) {
        if (!(node instanceof PublicKey key)) {
            return super.materialProperties(node);
        }
        final RelatedCryptoMaterialProperties17 properties =
                new RelatedCryptoMaterialProperties17();
        properties.fingerprint = key.getFingerprint().map(CBOMMapping17::hash).orElse(null);
        return properties;
    }

    @Nonnull
    private static Hash hash(@Nonnull Sha256Fingerprint fingerprint) {
        return new Hash(Hash.Algorithm.SHA_256, fingerprint.hex());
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
                            .map(CBOMMapping17::keyUsageName)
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

    @Override
    void writeFindings(@Nonnull ComponentRegistry registry, @Nonnull Bom bom) {
        super.writeFindings(registry, bom);
        // Project the retained references after merging. Rebuild, rather than append, because a
        // caller can read the report repeatedly and add more findings between reads.
        final Map<String, String> types = new HashMap<>();
        for (Component component : bom.getComponents()) {
            final String type = linkType(component.getCryptoProperties());
            if (type != null) {
                types.put(component.getBomRef(), type);
            }
        }
        for (Component component : bom.getComponents()) {
            final CryptoProperties crypto = component.getCryptoProperties();
            if (crypto == null) {
                continue;
            }
            switch (crypto.getAssetType()) {
                case CERTIFICATE ->
                        writeCertificateLinks(
                                crypto.getCertificateProperties(),
                                types,
                                registry.issuerRefs(component.getBomRef()));
                case RELATED_CRYPTO_MATERIAL ->
                        writeMaterialLinks(crypto.getRelatedCryptoMaterialProperties(), types);
                case PROTOCOL -> {
                    writeProtocolLinks(crypto.getProtocolProperties(), types);
                    writeTlsGroups(crypto.getProtocolProperties(), registry.namedGroups(component));
                }
            }
        }
    }

    /**
     * The schema leaves the link type open and gives {@code algorithm}, {@code publicKey} and
     * {@code privateKey} as examples; its own reports add {@code certificate}. By default use the
     * asset type, or the key type for keys, in camel case.
     */
    @Nullable private static String linkType(@Nullable CryptoProperties crypto) {
        if (crypto == null || crypto.getAssetType() == null) {
            return null;
        }
        final RelatedCryptoMaterialProperties material =
                crypto.getRelatedCryptoMaterialProperties();
        final String name =
                crypto.getAssetType() == AssetType.RELATED_CRYPTO_MATERIAL
                                && material != null
                                && material.getType() != null
                        ? material.getType().getName()
                        : crypto.getAssetType().getName();
        final StringBuilder camel = new StringBuilder(name.length());
        boolean upper = false;
        for (char c : name.toCharArray()) {
            if (c == '-') {
                upper = true;
            } else {
                camel.append(upper ? Character.toUpperCase(c) : c);
                upper = false;
            }
        }
        return camel.toString();
    }

    private static void writeCertificateLinks(
            @Nonnull CertificateProperties certificate,
            @Nonnull Map<String, String> types,
            @Nonnull List<String> issuerRefs) {
        final List<RelatedCryptographicAsset> links = new ArrayList<>();
        addLink(links, certificate.getSubjectPublicKeyRef(), types);
        addLink(links, certificate.getSignatureAlgorithmRef(), types);
        // Distinct issuer certificates can share a public key.
        issuerRefs.forEach(ref -> links.add(link("issuer", ref)));
        certificate.setRelatedCryptographicAssets(links.isEmpty() ? null : links);
    }

    private static void writeMaterialLinks(
            @Nonnull RelatedCryptoMaterialProperties material, @Nonnull Map<String, String> types) {
        // securedBy.algorithmRef describes the protecting algorithm and remains a separate field.
        final List<RelatedCryptographicAsset> links = new ArrayList<>();
        addLink(links, material.getAlgorithmRef(), types);
        material.setRelatedCryptographicAssets(links.isEmpty() ? null : links);
    }

    private static void writeProtocolLinks(
            @Nonnull ProtocolProperties protocol, @Nonnull Map<String, String> types) {
        final List<RelatedCryptographicAsset> links = new ArrayList<>();
        if (protocol.getCryptoRefArray() != null) {
            protocol.getCryptoRefArray().forEach(ref -> addLink(links, ref, types));
        }
        protocol.setRelatedCryptographicAssets(links.isEmpty() ? null : links);
    }

    private static void addLink(
            @Nonnull List<RelatedCryptographicAsset> links,
            @Nullable String ref,
            @Nonnull Map<String, String> types) {
        final String type = ref == null ? null : types.get(ref);
        if (type != null) {
            links.add(link(type, ref));
        }
    }

    @Nonnull
    private static RelatedCryptographicAsset link(@Nonnull String type, @Nonnull String ref) {
        final RelatedCryptographicAsset asset = new RelatedCryptographicAsset();
        asset.setType(type);
        asset.setRef(ref);
        return asset;
    }

    /**
     * 1.7 states TLS named groups only on a cipher suite. The groups configured with a protocol
     * apply to whichever of its suites is negotiated, so add them to each suite, or to one unnamed
     * suite when no suite is known.
     */
    private static void writeTlsGroups(
            @Nonnull ProtocolProperties protocol, @Nonnull List<String> groups) {
        if (groups.isEmpty()) {
            return;
        }
        // Drop the unnamed suite of an earlier read; suites found since then take its place.
        final List<CipherSuite> suites =
                protocol.getCipherSuites() == null
                        ? new ArrayList<>()
                        : protocol.getCipherSuites().stream()
                                .filter(suite -> !isGroupsOnly(suite))
                                .collect(Collectors.toCollection(ArrayList::new));
        if (suites.isEmpty()) {
            suites.add(new CipherSuite());
        }
        suites.forEach(suite -> suite.setTlsGroups(groups));
        protocol.setCipherSuites(suites);
    }

    private static boolean isGroupsOnly(@Nonnull CipherSuite suite) {
        return suite.getName() == null
                && suite.getAlgorithms() == null
                && suite.getIdentifiers() == null;
    }
}
