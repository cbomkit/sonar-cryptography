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
package com.ibm.mapper.mapper.openssl;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.mapper.ssl.CipherSuiteMapper;
import com.ibm.mapper.mapper.ssl.NamedGroupMapper;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Identifier;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyEncapsulationMechanism;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class OpenSslTlsMapperTest {
    private final OpenSslTlsMapper mapper = new OpenSslTlsMapper();
    private final DetectionLocation location =
            new DetectionLocation("openssl.cnf", 17, null, List.of("server:setting"), null);

    @Test
    void cipherStringResolvesOpenSslNamesWithTheirIdentifiersAndAlgorithms() {
        final TLS tls =
                mapper.cipherString(
                                "ECDHE-ECDSA-AES256-GCM-SHA384:DHE-RSA-AES256-GCM-SHA384", location)
                        .orElseThrow();
        assertThat(tls.asString()).isEqualTo("TLS");
        assertThat(tls.getVersion()).isEmpty();
        assertThat(tls.getDetectionContext()).isSameAs(location);
        final List<CipherSuite> suites = tls.getCipherSuits().orElseThrow().getCollection();
        assertThat(suites)
                .extracting(CipherSuite::getName)
                .containsExactly(
                        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
                        "TLS_DHE_RSA_WITH_AES_256_GCM_SHA384");
        final CipherSuite first = suites.getFirst();
        assertThat(first.getDetectionContext()).isSameAs(location);
        assertThat(first.getIdentifierCollection().orElseThrow().getCollection())
                .extracting(Identifier::getValue)
                .containsExactly("0xC0", "0x2C");
        assertThat(first.getAssetCollection().orElseThrow().getCollection())
                .extracting(INode::asString)
                .containsExactly("ECDH", "AES-256-GCM", "ECDSA", "SHA-384");
    }

    @Test
    void cipherSuitesConfiguresTls13() {
        final TLS tls =
                mapper.cipherSuites("TLS_AES_128_GCM_SHA256:TLS_CHACHA20_POLY1305_SHA256", location)
                        .orElseThrow();
        assertThat(tls.asString()).isEqualTo("TLSv1.3");
        assertThat(tls.getVersion()).map(Version::getValue).contains("1.3");
        assertThat(tls.getCipherSuits().orElseThrow().getCollection())
                .extracting(CipherSuite::getName)
                .containsExactly("TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256");
    }

    @Test
    void settingDeterminesTheVersionAndOnlyExplicitSuitesSurviveInOrder() {
        final String selection =
                " :,AES128-SHA, HIGH\tTLS_AES_128_GCM_SHA256::!AES128-SHA\n"
                        + "unknown TLS_RSA_WITH_AES_128_CBC_SHA,";
        final TLS legacy = mapper.cipherString(selection, location).orElseThrow();
        final TLS modern = mapper.cipherSuites(selection, location).orElseThrow();
        assertThat(legacy.getVersion()).isEmpty();
        assertThat(modern.getVersion()).map(Version::getValue).contains("1.3");
        for (TLS tls : List.of(legacy, modern)) {
            assertThat(tls.getCipherSuits().orElseThrow().getCollection())
                    .extracting(CipherSuite::getName)
                    .containsExactly(
                            "TLS_RSA_WITH_AES_128_CBC_SHA",
                            "TLS_AES_128_GCM_SHA256",
                            "TLS_RSA_WITH_AES_128_CBC_SHA");
        }
    }

    @Test
    void openSslMatchesCaseInsensitivelyAndKeepsCanonicalIanaSpelling() {
        final TLS tls =
                mapper.cipherString(
                                "ecdhe-rsa-aes128-gcm-sha256:TLS_DH_ANON_WITH_AES_128_CBC_SHA",
                                location)
                        .orElseThrow();
        assertThat(tls.getCipherSuits().orElseThrow().getCollection())
                .extracting(CipherSuite::getName)
                .containsExactly(
                        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
                        "TLS_DH_anon_WITH_AES_128_CBC_SHA");
        assertThat(CipherSuiteMapper.findCipherSuite("ecdhe-rsa-aes128-gcm-sha256")).isEmpty();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                " ,::\t",
                "HIGH:DEFAULT:!aNULL",
                "DEFAULT@SECLEVEL=2",
                "-AES128-SHA:+AES128-SHA:!AES128-SHA",
                "AES128-SHA/DES-CBC3-SHA",
                "TLS_UNKNOWN"
            })
    void noResolvedSuitesMeansNoProtocol(String value) {
        assertThat(mapper.cipherString(value, location)).isEmpty();
        assertThat(mapper.cipherSuites(value, location)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"SSL_RSA_WITH_NULL_SHA", "TLS_ECDHE_ECDSA_AES_256_GCM_SHA384"})
    void otherLibrariesAliasesStayOutOfOpenSsl(String name) {
        assertThat(CipherSuiteMapper.findCipherSuite(name)).isPresent();
        assertThat(mapper.cipherString(name, location)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"TLSv1, 1.0", "TLSv1.1, 1.1", "' TLSv1.2 ', 1.2", "TLSv1.3, 1.3"})
    void protocolBoundNamesOneVersion(String value, String version) {
        final TLS tls = mapper.protocolBound(value, location).orElseThrow();
        assertThat(tls.asString()).isEqualTo("TLSv" + version);
        assertThat(tls.getVersion()).map(Version::getValue).contains(version);
        assertThat(tls.getDetectionContext()).isSameAs(location);
        assertThat(tls.getCipherSuits()).isEmpty();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {"None", "SSLv3", "DTLSv1.2", "TLSv1.0", "TLSv1.4", "tlsv1.3", "TLSv1.2x"})
    void ignoresUnsupportedOrPartialBounds(String value) {
        assertThat(mapper.protocolBound(value, location)).isEmpty();
    }

    @Test
    void aHybridIsOneGroupWithBothComponents() {
        final List<NamedGroup> groups =
                mapper.groups("X25519MLKEM768:X25519:P-256:?secp384r1", location);
        assertThat(groups)
                .extracting(NamedGroup::asString)
                .containsExactly("X25519MLKEM768", "X25519", "P-256", "secp384r1");
        assertThat(groups)
                .extracting(
                        group -> group.hasChildOfType(KeyAgreement.class).orElseThrow().asString())
                .containsExactly("x25519", "x25519", "ECDH-secp256r1", "ECDH-secp384r1");
        assertThat(groups.getFirst().hasChildOfType(KeyEncapsulationMechanism.class))
                .map(INode::asString)
                .contains("ML-KEM-768");
        assertThat(groups.get(1).hasChildOfType(KeyEncapsulationMechanism.class)).isEmpty();
        for (NamedGroup group : groups) {
            assertThat(group.getDetectionContext()).isSameAs(location);
            assertThat(group.getChildren().values())
                    .allSatisfy(child ->
                            assertThat(((ILocatedNode) child).getDetectionContext())
                                    .isSameAs(location));
        }
    }

    @Test
    void keySharesAndTupleBoundariesKeepExplicitGroupsInOrder() {
        assertThat(mapper.groups("P-521:*P-256/*P-384/*X25519:P-384:ffdhe2048", location))
                .extracting(NamedGroup::asString)
                .containsExactly("P-521", "P-256", "P-384", "X25519", "P-384", "ffdhe2048");
        assertThat(mapper.groups("?*X25519:*?brainpoolP256r1tls13/?*unknown", location))
                .extracting(NamedGroup::asString)
                .containsExactly("X25519", "brainpoolP256r1tls13");
    }

    @Test
    void aliasesKeepTheirSpellingAndDoNotExtendTheStandardGroupNames() {
        final List<NamedGroup> groups =
                mapper.groups("unknown :?p-256,prime256v1\tP-384::?UNKNOWN:P-521 P-384", location);
        assertThat(groups)
                .extracting(NamedGroup::asString)
                .containsExactly("p-256", "prime256v1", "P-384", "P-521", "P-384");
        assertThat(groups)
                .extracting(
                        group -> group.hasChildOfType(KeyAgreement.class).orElseThrow().asString())
                .containsExactly(
                        "ECDH-secp256r1",
                        "ECDH-secp256r1",
                        "ECDH-secp384r1",
                        "ECDH-secp521r1",
                        "ECDH-secp384r1");
        assertThat(new NamedGroupMapper().parse("P-256", location)).isEmpty();
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {
                " :,\t",
                "unknown:?unknown:?:??X25519",
                "Ed25519:Ed448",
                "DEFAULT:*DEFAULT:-P-256/*-X25519",
                "**X25519:*?*P-384:?*?P-521"
            })
    void ignoresUnknownGroupsAndUnsupportedExpressions(String value) {
        assertThat(mapper.groups(value, location)).isEmpty();
    }
}
