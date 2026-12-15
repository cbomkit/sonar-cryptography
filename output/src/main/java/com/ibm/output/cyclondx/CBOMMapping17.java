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
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Protocol;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.BiFunction;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptographicAsset;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.ProtocolType;
import org.cyclonedx.model.component.evidence.Occurrence;

/**
 * CycloneDX 1.7 adds registry identifiers and typed relationships. Keep the corresponding 1.6
 * fields for consumers that still read them, including free-text curves outside the registry.
 */
final class CBOMMapping17 extends CBOMMapping {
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
                CryptographyRegistry.family(node, curve, properties.getPadding()));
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

    @Override
    void writeFindings(@Nonnull ComponentRegistry registry, @Nonnull Bom bom) {
        super.writeFindings(registry, bom);
        // Project the retained references after merging. Rebuild, rather than append, because a
        // caller can read the report repeatedly and add more findings between reads.
        final Map<String, String> types = new HashMap<>();
        final List<ProtocolProperties> protocols = new ArrayList<>();
        for (Component component : bom.getComponents()) {
            final CryptoProperties crypto = component.getCryptoProperties();
            if (crypto == null) {
                continue;
            }
            types.put(component.getBomRef(), crypto.getAssetType().getName());
            switch (crypto.getAssetType()) {
                case CERTIFICATE -> writeCertificateLinks(crypto.getCertificateProperties());
                case RELATED_CRYPTO_MATERIAL ->
                        writeMaterialLinks(crypto.getRelatedCryptoMaterialProperties());
                case PROTOCOL -> protocols.add(crypto.getProtocolProperties());
            }
        }
        // A protocol may refer to assets that follow it in the component list.
        protocols.forEach(protocol -> writeProtocolLinks(protocol, types));
    }

    private static void writeCertificateLinks(@Nonnull CertificateProperties certificate) {
        final List<RelatedCryptographicAsset> links = new ArrayList<>();
        if (certificate.getSubjectPublicKeyRef() != null) {
            links.add(link("publicKey", certificate.getSubjectPublicKeyRef()));
        }
        if (certificate.getSignatureAlgorithmRef() != null) {
            links.add(link("algorithm", certificate.getSignatureAlgorithmRef()));
        }
        certificate.setRelatedCryptographicAssets(links.isEmpty() ? null : links);
    }

    private static void writeMaterialLinks(@Nonnull RelatedCryptoMaterialProperties material) {
        // securedBy.algorithmRef describes the protecting algorithm and remains a separate field.
        final String algorithm = material.getAlgorithmRef();
        material.setRelatedCryptographicAssets(
                algorithm == null ? null : List.of(link("algorithm", algorithm)));
    }

    private static void writeProtocolLinks(
            @Nonnull ProtocolProperties protocol, @Nonnull Map<String, String> types) {
        if (protocol.getCryptoRefArray() != null) {
            protocol.setRelatedCryptographicAssets(
                    protocol.getCryptoRefArray().stream()
                            .filter(types::containsKey)
                            .map(ref -> link(types.get(ref), ref))
                            .toList());
        }
    }

    @Nonnull
    private static RelatedCryptographicAsset link(@Nonnull String type, @Nonnull String ref) {
        final RelatedCryptographicAsset asset = new RelatedCryptographicAsset();
        asset.setType(type);
        asset.setRef(ref);
        return asset;
    }
}
