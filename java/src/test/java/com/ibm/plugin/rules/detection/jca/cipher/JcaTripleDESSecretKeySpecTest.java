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
package com.ibm.plugin.rules.detection.jca.cipher;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import com.ibm.plugin.TestBase;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class JcaTripleDESSecretKeySpecTest extends TestBase {
    private static final String SOURCE =
            "src/test/files/rules/detection/jca/cipher/JcaTripleDESSecretKeySpecTestFile.java";
    private final List<INode> findings = new ArrayList<>();

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void reportsKeyBitsWithoutParityAndKeepsUnknownPaddingSeparate(Version version)
            throws Exception {
        // The key bytes include parity bits that do not count toward the Triple DES key length.
        CheckVerifier.newVerifier().onFile(SOURCE).withChecks(this).verifyIssues();

        assertThat(findings).hasSize(9);
        assertKey(findings.get(0), "3DES-168", 168);
        assertKey(findings.get(1), "3DES-168-CBC", 168);
        assertKey(findings.get(2).getChildren().get(SecretKey.class), "3DES-168", 168);
        assertKey(findings.get(3), "3DES-112", 112);
        assertKey(findings.get(4), "3DES-112-CBC", 112);

        // Generator sizes are already in bits, and every AES key byte contributes eight bits.
        assertKey(findings.get(5), "3DES-168", 168);
        assertKey(findings.get(6), "3DES-112", 112);
        assertKey(findings.get(7), "AES-192", 192);
        assertThat(findings.get(8).asString()).isEqualTo("3DES-CBC");
        assertThat(findings.get(8).hasChildOfType(KeyLength.class)).isEmpty();

        // The OpenSSL cipher shares the Java cipher's name but has no known padding.
        findings.add(
                new OpenSslCipherMapper()
                        .parseByName("DES-EDE3-CBC", new DetectionLocation("keys/legacy.pem"))
                        .orElseThrow());
        final CBOMOptions options =
                CBOMOptions.builder().specVersion(version).projectDirectory(Path.of("")).build();
        final Bom bom = new CBOMOutputFileFactory(options).createOutputFormat(findings).getBom();
        final String json = BomGeneratorFactory.createJson(version, bom).toJsonString();
        assertThat(new JsonParser().validate(json, version)).isEmpty();
        final JsonNode components = new ObjectMapper().readTree(json).required("components");
        final Map<String, List<JsonNode>> byName =
                StreamSupport.stream(components.spliterator(), false)
                        .collect(Collectors.groupingBy(c -> c.required("name").asText()));
        assertThat(byName)
                .containsKeys("3DES-168", "3DES-112", "3DES-168-CBC", "3DES-112-CBC", "3DES-CBC")
                .doesNotContainKeys("3DES-192", "3DES-128", "3DES-192-CBC", "3DES-128-CBC");

        // Only the PKCS5 variant belongs to the Java key.
        final List<JsonNode> variants = byName.get("3DES-168-CBC");
        assertThat(variants)
                .hasSize(2)
                .extracting(c -> c.required("bom-ref"))
                .doesNotHaveDuplicates();
        final String padding = "/cryptoProperties/algorithmProperties/padding";
        final JsonNode javaCipher =
                only(
                        variants.stream()
                                .filter(c -> "pkcs5".equals(c.at(padding).asText()))
                                .toList());
        final JsonNode pemCipher =
                only(variants.stream().filter(c -> c.at(padding).isMissingNode()).toList());
        assertThat(javaCipher.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactly(SOURCE);
        assertThat(pemCipher.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactly("keys/legacy.pem");
        assertCipher(components, javaCipher, 168);

        // Equivalent Java detections still share one component for each configuration.
        assertCipher(components, only(byName.get("3DES-112-CBC")), 112);
        assertCipher(components, only(byName.get("3DES-168")), 168);
        assertCipher(components, only(byName.get("3DES-112")), 112);
        assertThat(only(byName.get("3DES-CBC")).findValue("parameterSetIdentifier")).isNull();
    }

    private static JsonNode only(List<JsonNode> matches) {
        assertThat(matches).hasSize(1);
        return matches.getFirst();
    }

    private static void assertKey(INode key, String name, int bits) {
        assertThat(key).isInstanceOf(SecretKey.class);
        assertThat(key.hasChildOfType(KeyLength.class).map(INode::asString))
                .contains(Integer.toString(bits));
        assertThat(key.hasChildOfType(BlockCipher.class).map(INode::asString)).contains(name);
    }

    private static void assertCipher(JsonNode components, JsonNode cipher, int bits) {
        assertThat(
                        cipher.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier")
                                .asText())
                .isEqualTo(Integer.toString(bits));
        assertThat(components.findValues("relatedCryptoMaterialProperties"))
                .filteredOn(key -> key.path("algorithmRef").equals(cipher.required("bom-ref")))
                .extracting(key -> key.required("size").asInt())
                .containsOnly(bits);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        findings.add(nodes.getFirst());
    }
}
