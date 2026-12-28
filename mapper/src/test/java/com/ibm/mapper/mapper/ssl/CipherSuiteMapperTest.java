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
package com.ibm.mapper.mapper.ssl;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.mapper.ssl.CipherSuiteMapper.HashRole;
import com.ibm.mapper.mapper.ssl.json.JsonCipherSuite;
import com.ibm.mapper.mapper.ssl.json.JsonCipherSuites;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Identifier;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.mapper.utils.Utils;
import java.util.List;
import java.util.Optional;
import org.junit.Test;

public class CipherSuiteMapperTest {

    @Test
    public void everyCatalogEntryHasAKnownHashRole() {
        EncryptionAlgorithmMapper mapper = new EncryptionAlgorithmMapper();
        DetectionLocation location = new DetectionLocation("Example.java");

        // Flag new ciphers or modes that need a record protection decision.
        for (JsonCipherSuite suite : JsonCipherSuites.CIPHER_SUITES.values()) {
            String label = suite.getEncAlgorithm().orElse(null);
            IAlgorithm encryption = mapper.parse(label, location).orElse(null);
            assertThat(CipherSuiteMapper.hashRole(suite, encryption))
                    .as("%s: %s", suite.getIanaName(), label)
                    .isNotEqualTo(HashRole.UNKNOWN);
        }
    }

    @Test
    public void unknownLabelsPreserveTheDigestWithoutInferringHmac() {
        DetectionLocation location = new DetectionLocation("Example.java");

        // Neither a partial label match nor missing metadata establishes a record HMAC.
        for (String label : new String[] {"UNKNOWN CBC", "RC4 UNKNOWN", "", null}) {
            JsonCipherSuite entry =
                    new JsonCipherSuite("example", null, null, null, null, null, label, "SHA256");
            CipherSuite suite = CipherSuiteMapper.toCipherSuite(entry, location);
            assertThat(suite.getAssetCollection().orElseThrow().getCollection())
                    .as("label: %s", label)
                    .extracting(INode::asString)
                    .containsExactly("SHA-256");
        }
    }

    @Test
    public void separatesTheRecordMacFromDsaAuthentication() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        final CipherSuiteMapper mapper = new CipherSuiteMapper();
        final Optional<? extends INode> node =
                mapper.parse("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256", testDetectionLocation);
        assertThat(node).isPresent();
        assertThat(node.get().is(CipherSuite.class)).isTrue();
        final CipherSuite cipherSuite = (CipherSuite) node.get();
        Utils.printNodeTree("tree", List.of(cipherSuite));

        assertThat(cipherSuite.getAssetCollection()).isPresent();
        assertThat(cipherSuite.getIdentifierCollection()).isPresent();

        final List<INode> assetCollection = cipherSuite.getAssetCollection().get().getCollection();
        final List<Identifier> identifierCollection =
                cipherSuite.getIdentifierCollection().get().getCollection();
        assertThat(assetCollection).isNotEmpty();
        assertThat(identifierCollection).isNotEmpty();

        assertThat(identifierCollection.stream().map(Identifier::asString))
                .contains("0x00", "0x6A");

        assertThat(assetCollection)
                .extracting(INode::asString)
                .containsExactly("FFDH", "AES-256-CBC", "DSA", "HMAC-SHA-256");
        assertThat(assetCollection.get(2).hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(assetCollection.get(3)).isInstanceOf(HMAC.class);
        assertThat(assetCollection.get(3).hasChildOfType(MessageDigest.class))
                .map(INode::asString)
                .contains("SHA-256");
    }

    @Test
    public void distinguishesRecordMacsFromTls13Digests() {
        // Export DES nodes omit the mode but still need the same MAC as other CBC suites.
        CipherSuiteMapper mapper = new CipherSuiteMapper();
        DetectionLocation location = new DetectionLocation("Example.java");
        for (String name :
                List.of(
                        "TLS_RSA_WITH_RC4_128_SHA",
                        "TLS_RSA_WITH_NULL_SHA",
                        "TLS_RSA_EXPORT_WITH_DES40_CBC_SHA",
                        "TLS_KRB5_EXPORT_WITH_DES_CBC_40_SHA")) {
            CipherSuite suite = mapper.parseOpenSsl(name, location).orElseThrow();
            assertThat(suite.getAssetCollection().orElseThrow().getCollection())
                    .extracting(INode::asString)
                    .contains("HMAC-SHA-1")
                    .doesNotContain("SHA-1");
        }

        // A TLS 1.3 suite names the digest used for key derivation.
        CipherSuite suite = mapper.parseOpenSsl("TLS_AES_128_GCM_SHA256", location).orElseThrow();
        assertThat(suite.getAssetCollection().orElseThrow().getCollection())
                .extracting(INode::asString)
                .containsExactly("AES-128-GCM", "SHA-256");
    }

    @Test
    public void nullCipherRequiresAHashToProduceAnHmac() {
        CipherSuiteMapper mapper = new CipherSuiteMapper();
        DetectionLocation location = new DetectionLocation("Example.java");

        // The initial null suite has neither encryption nor authentication.
        CipherSuite empty = mapper.parseOpenSsl("TLS_NULL_WITH_NULL_NULL", location).orElseThrow();
        assertThat(empty.getAssetCollection().orElseThrow().getCollection()).isEmpty();

        // RFC 9150 uses HMAC for integrity and the same hash for key derivation.
        CipherSuite integrity = mapper.parseOpenSsl("TLS_SHA256_SHA256", location).orElseThrow();
        assertThat(integrity.getAssetCollection().orElseThrow().getCollection())
                .extracting(INode::asString)
                .containsExactly("SHA-256", "HMAC-SHA-256");
    }

    @Test
    public void gostRecordMacsKeepTheDigestSeparate() {
        CipherSuiteMapper mapper = new CipherSuiteMapper();
        DetectionLocation location = new DetectionLocation("Example.java");

        // The suite hash is independent of IMIT and OMAC.
        for (String name :
                List.of(
                        "TLS_GOSTR341112_256_WITH_28147_CNT_IMIT",
                        "TLS_GOSTR341112_256_WITH_MAGMA_CTR_OMAC",
                        "TLS_GOSTR341112_256_WITH_KUZNYECHIK_CTR_OMAC")) {
            CipherSuite suite = mapper.parseOpenSsl(name, location).orElseThrow();
            List<INode> assets = suite.getAssetCollection().orElseThrow().getCollection();
            assertThat(assets).extracting(INode::asString).contains("GOSTR341112");
            assertThat(assets).noneMatch(HMAC.class::isInstance);
        }
    }

    @Test
    public void findingTest() {
        assertThat(CipherSuiteMapper.findCipherSuite("TLS_DHE_DSS_WITH_AES_256_CBC_SHA256"))
                .isPresent();
        assertThat(CipherSuiteMapper.findCipherSuite("TLS_DHE_DSS_AES_256_CBC_SHA256")).isPresent();
        assertThat(CipherSuiteMapper.findCipherSuite("DHE-DSS-AES256-SHA256")).isPresent();
    }
}
