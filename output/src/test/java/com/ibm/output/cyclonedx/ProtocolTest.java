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
package com.ibm.output.cyclonedx;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.Identifier;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.DH;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.collections.AssetCollection;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.collections.IdentifierCollection;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.protocol.IPSec;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.Mode;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.ProtocolType;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.junit.jupiter.api.Test;

class ProtocolTest extends TestBase {

    @Test
    void protocolAndAlgorithmWithTheSameNameKeepDistinctReferences() {
        this.assertsNodes(
                () -> {
                    final Protocol exchange = new Protocol("ECDH", detectionLocation);
                    exchange.put(new ECDH(detectionLocation));
                    return List.of(new ECDH(detectionLocation), exchange, exchange.deepCopy());
                },
                bom -> {
                    final Map<AssetType, Component> components =
                            bom.getComponents().stream()
                                    .collect(
                                            Collectors.toMap(
                                                    c -> c.getCryptoProperties().getAssetType(),
                                                    Function.identity()));
                    assertThat(components)
                            .containsOnlyKeys(AssetType.PROTOCOL, AssetType.ALGORITHM);
                    final Component protocol = components.get(AssetType.PROTOCOL);
                    final Component algorithm = components.get(AssetType.ALGORITHM);
                    assertThat(protocol.getBomRef()).isNotEqualTo(algorithm.getBomRef());
                    assertThat(
                                    protocol.getCryptoProperties()
                                            .getProtocolProperties()
                                            .getCryptoRefArray())
                            .containsExactly(algorithm.getBomRef());
                    assertThat(bom.getDependencies())
                            .singleElement()
                            .satisfies(dependency -> {
                                assertThat(dependency.getRef()).isEqualTo(protocol.getBomRef());
                                assertThat(dependency.getDependencies())
                                        .extracting(Dependency::getRef)
                                        .containsExactly(algorithm.getBomRef());
                            });
                });
    }

    @Test
    void onlyTheProtocolOccurrenceCarriesTheGroupName() {
        final DetectionLocation source =
                new DetectionLocation("Example.java", 13, 8, List.of("source context"), "jdk");
        final NamedGroup hybrid = new NamedGroup("X25519MLKEM768", source);
        hybrid.put(new X25519(source));
        hybrid.put(new MLKEM(768, source));

        this.assertsNode(
                () -> new TLS(hybrid),
                bom -> {
                    assertThat(bom.getComponents())
                            .extracting(Component::getName)
                            .containsExactlyInAnyOrder("TLS", "x25519", "ML-KEM-768");
                    for (Component component : bom.getComponents()) {
                        assertThat(component.getEvidence().getOccurrences())
                                .extracting(Occurrence::getAdditionalContext)
                                .containsExactly(
                                        component.getName().equals("TLS")
                                                ? "X25519MLKEM768"
                                                : "source context");
                    }
                });
    }

    @Test
    void base() {
        this.assertsNode(
                () -> new TLS(new Version("1.3", detectionLocation)),
                bom -> {
                    assertThat(bom.getComponents()).hasSize(1);
                    assertThat(bom.getComponents())
                            .anyMatch(component -> {
                                asserts(component.getEvidence());
                                CryptoProperties c = component.getCryptoProperties();
                                return component.getName().equals("TLSv1.3")
                                        && c.getProtocolProperties()
                                                .getType()
                                                .equals(ProtocolType.TLS)
                                        && c.getProtocolProperties().getVersion().equals("1.3");
                            });
                });
    }

    @Test
    void cipherSuite() {
        this.assertsNode(
                () -> {
                    final CipherSuite cipherSuite =
                            new CipherSuite(
                                    "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", detectionLocation);
                    final DH dh = new DH(KeyAgreement.class, detectionLocation);
                    final AES aes = new AES(256, new CBC(detectionLocation), detectionLocation);
                    final DSA dsa = new DSA(new SHA2(256, detectionLocation));
                    dsa.put(new Oid("2.16.840.1.101.3.4.3.2", detectionLocation));
                    final AssetCollection assetCollection =
                            new AssetCollection(List.of(dh, aes, dsa));
                    final IdentifierCollection identifierCollection =
                            new IdentifierCollection(
                                    List.of(
                                            new Identifier("0x00", detectionLocation),
                                            new Identifier("0x6A", detectionLocation)));
                    cipherSuite.put(assetCollection);
                    cipherSuite.put(identifierCollection);
                    return cipherSuite;
                },
                bom -> {
                    assertThat(bom.getComponents()).hasSize(5);
                    assertThat(bom.getComponents().stream().map(Component::getName))
                            .contains("DSA-SHA-256", "SHA-256", "AES-256-CBC", "TLS", "FFDH");

                    for (Component component : bom.getComponents()) {
                        asserts(component.getEvidence());
                        assertThat(component.getCryptoProperties()).isNotNull();
                        final CryptoProperties cryptoProperties = component.getCryptoProperties();

                        if (cryptoProperties.getAssetType().equals(AssetType.ALGORITHM)) {
                            assertThat(cryptoProperties.getAlgorithmProperties()).isNotNull();
                            final AlgorithmProperties algorithmProperties =
                                    cryptoProperties.getAlgorithmProperties();
                            if (algorithmProperties.getPrimitive().equals(Primitive.SIGNATURE)) {
                                assertThat(component.getName()).isEqualTo("DSA-SHA-256");
                                assertThat(cryptoProperties.getOid())
                                        .isEqualTo("2.16.840.1.101.3.4.3.2");
                            } else if (algorithmProperties.getPrimitive().equals(Primitive.HASH)) {
                                assertThat(component.getName()).isEqualTo("SHA-256");
                                assertThat(algorithmProperties.getParameterSetIdentifier())
                                        .isEqualTo("256");
                            } else if (algorithmProperties
                                    .getPrimitive()
                                    .equals(Primitive.KEY_AGREE)) {
                                assertThat(component.getName()).isEqualTo("FFDH");
                                assertThat(cryptoProperties.getOid())
                                        .isEqualTo("1.2.840.113549.1.3.1");
                            } else if (algorithmProperties
                                    .getPrimitive()
                                    .equals(Primitive.BLOCK_CIPHER)) {
                                assertThat(component.getName()).isEqualTo("AES-256-CBC");
                                assertThat(algorithmProperties.getMode()).isEqualTo(Mode.CBC);
                                assertThat(algorithmProperties.getParameterSetIdentifier())
                                        .isEqualTo("256");
                            } else {
                                throw new AssertionError();
                            }
                        } else if (cryptoProperties.getAssetType().equals(AssetType.PROTOCOL)) {
                            assertThat(cryptoProperties.getProtocolProperties()).isNotNull();
                            final ProtocolProperties protocolProperties =
                                    cryptoProperties.getProtocolProperties();
                            assertThat(protocolProperties.getType()).isEqualTo(ProtocolType.TLS);
                            assertThat(protocolProperties.getVersion()).isNull();
                            assertThat(protocolProperties.getCipherSuites()).isNotNull();
                            assertThat(protocolProperties.getCipherSuites()).hasSize(1);

                            final org.cyclonedx.model.component.crypto.CipherSuite cipherSuite =
                                    protocolProperties.getCipherSuites().get(0);
                            assertThat(cipherSuite.getName())
                                    .isEqualTo("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256");

                            assertThat(cipherSuite.getAlgorithms()).hasSize(3);
                            assertThat(cipherSuite.getIdentifiers()).contains("0x00", "0x6A");
                        }
                    }
                });
    }

    @Test
    void protocolWithCipherSuite() {
        this.assertsNode(
                () -> {
                    final TLS tls = new TLS(new Version("1.3", detectionLocation));

                    final CipherSuite cipherSuite =
                            new CipherSuite(
                                    "TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", detectionLocation);
                    final DH dh = new DH(KeyAgreement.class, detectionLocation);
                    final AES aes = new AES(256, new CBC(detectionLocation), detectionLocation);
                    final DSA dsa = new DSA(new SHA2(256, detectionLocation));
                    dsa.put(new Oid("2.16.840.1.101.3.4.3.2", detectionLocation));
                    final AssetCollection assetCollection =
                            new AssetCollection(List.of(dh, aes, dsa));
                    final IdentifierCollection identifierCollection =
                            new IdentifierCollection(
                                    List.of(
                                            new Identifier("0x00", detectionLocation),
                                            new Identifier("0x6A", detectionLocation)));
                    cipherSuite.put(assetCollection);
                    cipherSuite.put(identifierCollection);

                    tls.put(new CipherSuiteCollection(List.of(cipherSuite)));
                    return tls;
                },
                bom -> {
                    assertThat(bom.getComponents()).hasSize(5);
                    assertThat(bom.getComponents().stream().map(Component::getName))
                            .contains("DSA-SHA-256", "SHA-256", "AES-256-CBC", "TLSv1.3", "FFDH");

                    for (Component component : bom.getComponents()) {
                        asserts(component.getEvidence());
                        assertThat(component.getCryptoProperties()).isNotNull();
                        final CryptoProperties cryptoProperties = component.getCryptoProperties();

                        if (cryptoProperties.getAssetType().equals(AssetType.ALGORITHM)) {
                            assertThat(cryptoProperties.getAlgorithmProperties()).isNotNull();
                            final AlgorithmProperties algorithmProperties =
                                    cryptoProperties.getAlgorithmProperties();
                            if (algorithmProperties.getPrimitive().equals(Primitive.SIGNATURE)) {
                                assertThat(component.getName()).isEqualTo("DSA-SHA-256");
                                assertThat(cryptoProperties.getOid())
                                        .isEqualTo("2.16.840.1.101.3.4.3.2");
                            } else if (algorithmProperties.getPrimitive().equals(Primitive.HASH)) {
                                assertThat(component.getName()).isEqualTo("SHA-256");
                                assertThat(algorithmProperties.getParameterSetIdentifier())
                                        .isEqualTo("256");
                            } else if (algorithmProperties
                                    .getPrimitive()
                                    .equals(Primitive.KEY_AGREE)) {
                                assertThat(component.getName()).isEqualTo("FFDH");
                                assertThat(cryptoProperties.getOid())
                                        .isEqualTo("1.2.840.113549.1.3.1");
                            } else if (algorithmProperties
                                    .getPrimitive()
                                    .equals(Primitive.BLOCK_CIPHER)) {
                                assertThat(component.getName()).isEqualTo("AES-256-CBC");
                                assertThat(algorithmProperties.getMode()).isEqualTo(Mode.CBC);
                                assertThat(algorithmProperties.getParameterSetIdentifier())
                                        .isEqualTo("256");
                            } else {
                                throw new AssertionError();
                            }
                        } else if (cryptoProperties.getAssetType().equals(AssetType.PROTOCOL)) {
                            assertThat(cryptoProperties.getProtocolProperties()).isNotNull();
                            final ProtocolProperties protocolProperties =
                                    cryptoProperties.getProtocolProperties();
                            assertThat(protocolProperties.getType()).isEqualTo(ProtocolType.TLS);
                            assertThat(protocolProperties.getVersion()).isEqualTo("1.3");
                            assertThat(protocolProperties.getCipherSuites()).isNotNull();
                            assertThat(protocolProperties.getCipherSuites()).hasSize(1);
                            assertThat(protocolProperties.getCryptoRefArray()).isNotNull();
                            assertThat(protocolProperties.getCryptoRefArray()).hasSize(3);

                            final org.cyclonedx.model.component.crypto.CipherSuite cipherSuite =
                                    protocolProperties.getCipherSuites().get(0);
                            assertThat(cipherSuite.getName())
                                    .isEqualTo("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256");

                            assertThat(cipherSuite.getAlgorithms()).hasSize(3);
                            assertThat(cipherSuite.getIdentifiers()).contains("0x00", "0x6A");
                        }
                    }
                });
    }

    @Test
    void reportsProtocolAndCipherSuitePropertiesOnTheirSharedComponent() {
        TLS tls = new TLS(detectionLocation);
        tls.addProperty("example:source", "config");
        CipherSuite suite = new CipherSuite("TLS_AES_128_GCM_SHA256", detectionLocation);
        suite.addProperty("example:source", "config");
        suite.addProperty("example:source", "policy");
        tls.put(new CipherSuiteCollection(List.of(suite)));
        CipherSuite standalone = new CipherSuite("TLS_AES_256_GCM_SHA384", detectionLocation);
        standalone.addProperty("example:source", "handshake");

        assertsNodes(
                () -> List.of(tls, standalone),
                bom -> {
                    assertThat(bom.getComponents())
                            .singleElement()
                            .satisfies(protocol -> {
                                assertThat(protocol.getName()).isEqualTo("TLS");
                                assertThat(protocol.getProperties())
                                        .containsExactly(
                                                new Property("example:source", "config"),
                                                new Property("example:source", "policy"),
                                                new Property("example:source", "handshake"));
                            });
                });
    }

    @Test
    void mergesTheCipherSuitesOfTwoDetectionsOfOneProtocol() {
        this.assertsNodes(
                () -> {
                    final TLS first = new TLS(detectionLocation);
                    first.put(
                            new CipherSuiteCollection(
                                    List.of(
                                            new CipherSuite(
                                                    "TLS_AES_128_GCM_SHA256",
                                                    new AssetCollection(
                                                            List.of(
                                                                    new AES(
                                                                            128,
                                                                            new GCM(
                                                                                    detectionLocation),
                                                                            detectionLocation))),
                                                    detectionLocation))));
                    final TLS second = new TLS(detectionLocation);
                    second.put(
                            new CipherSuiteCollection(
                                    List.of(
                                            new CipherSuite(
                                                    "TLS_RSA_WITH_AES_256_CBC_SHA",
                                                    new AssetCollection(
                                                            List.of(new RSA(detectionLocation))),
                                                    detectionLocation))));
                    return List.of(first, second);
                },
                bom -> {
                    final Component tls =
                            bom.getComponents().stream()
                                    .filter(component -> component.getName().equals("TLS"))
                                    .findFirst()
                                    .orElseThrow();
                    final ProtocolProperties properties =
                            tls.getCryptoProperties().getProtocolProperties();
                    assertThat(properties.getCipherSuites())
                            .extracting(org.cyclonedx.model.component.crypto.CipherSuite::getName)
                            .containsExactly(
                                    "TLS_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_256_CBC_SHA");

                    // Both suites' algorithms are in the report and depend on the kept protocol.
                    final List<String> refs =
                            bom.getComponents().stream().map(Component::getBomRef).toList();
                    assertThat(refs)
                            .containsAll(properties.getCryptoRefArray())
                            .containsAll(
                                    properties.getCipherSuites().stream()
                                            .flatMap(suite -> suite.getAlgorithms().stream())
                                            .toList());
                    assertThat(properties.getCryptoRefArray()).hasSize(2);
                    assertThat(bom.getDependencies())
                            .extracting(Dependency::getRef)
                            .isSubsetOf(refs);
                });
    }

    @Test
    void protocolOther() {
        this.assertsNode(
                () -> {
                    final IPSec ipsec = new IPSec(detectionLocation);
                    ipsec.put(new AES(128, new CBC(detectionLocation), detectionLocation));
                    ipsec.put(new RSA(detectionLocation));
                    return ipsec;
                },
                bom -> {
                    assertThat(bom.getComponents()).hasSize(3);
                    assertThat(bom.getComponents().stream().map(Component::getName))
                            .contains("AES-128-CBC", "RSA", "IPSec");

                    for (Component component : bom.getComponents()) {
                        asserts(component.getEvidence());
                        assertThat(component.getCryptoProperties()).isNotNull();
                        final CryptoProperties cryptoProperties = component.getCryptoProperties();
                        if (cryptoProperties.getAssetType().equals(AssetType.PROTOCOL)) {
                            assertThat(component.getName()).isEqualTo("IPSec");
                            assertThat(cryptoProperties.getProtocolProperties()).isNotNull();
                            final ProtocolProperties protocolProperties =
                                    cryptoProperties.getProtocolProperties();
                            assertThat(protocolProperties.getType()).isEqualTo(ProtocolType.IPSEC);
                            assertThat(protocolProperties.getVersion()).isNull();
                            assertThat(protocolProperties.getCipherSuites()).isNull();
                            assertThat(protocolProperties.getCryptoRefArray()).isNotNull();
                            assertThat(protocolProperties.getCryptoRefArray()).hasSize(2);
                        }
                    }
                });
    }
}
