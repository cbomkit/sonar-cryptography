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
package com.ibm.output.cyclonedx;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

class KeyMetadataTest {
    private static final DetectionLocation KEY_LOCATION =
            new DetectionLocation("keys/input.key", 3, 0);
    private static final DetectionLocation ALGORITHM_LOCATION =
            new DetectionLocation("algorithms.txt");
    private static final String PUBLIC_KEY_PEM =
            """
            -----BEGIN PUBLIC KEY-----
            MCowBQYDK2VwAyEA11qYAYKxCrfVS/7TyWQHOg7hcvPapiMlrwIaaPcHURo=
            -----END PUBLIC KEY-----
            """;
    private static final byte[] PUBLIC_KEY_DER =
            HexFormat.of()
                    .parseHex(
                            "302a300506032b6570032100d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");

    private final ObjectMapper json = new ObjectMapper();

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = {"PEM", "DER", "OpenSSH", "PKCS#8", "vendor/custom-key"})
    void preservesMetadataWhenTheAlgorithmIsUnknown(String keyFormat) throws Exception {
        // Exercise both types after copying, with no algorithm or public content supplied.
        PublicKey publicKey = new PublicKey(KEY_LOCATION, keyFormat);
        PrivateKey privateKey = new PrivateKey(KEY_LOCATION, keyFormat);
        JsonNode document = document(publicKey.deepCopy(), privateKey.deepCopy());

        // Only the reported metadata appears, with no invented format, content, or dependency.
        assertThat(document.required("components").size()).isEqualTo(2);
        for (String type : List.of("public-key", "private-key")) {
            JsonNode key = key(document, type);
            JsonNode properties = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
            assertOccurrence(key, KEY_LOCATION);
            Key input;
            if (type.equals("public-key")) {
                input = publicKey;
            } else {
                input = privateKey;
            }
            assertThat(key.required("name").asText()).isEqualTo(type + "@" + input.getUuid());
            assertThat(key.required("bom-ref").asText()).isEqualTo(input.getUuid().toString());
            if (keyFormat == null) {
                assertThat(properties.has("format")).isFalse();
            } else {
                assertThat(properties.required("format").asText()).isEqualTo(keyFormat);
            }
            assertThat(properties.has("value")).isFalse();
            assertThat(properties.has("fingerprint")).isFalse();
            assertThat(properties.has("algorithmRef")).isFalse();
            assertThat(dependencies(document, key)).isEmpty();
        }
    }

    @Test
    void copiesReuseTheOriginalKeyComponent() throws Exception {
        // Copying a key preserves its identity, while an independent detection gets a new UUID.
        PublicKey first = new PublicKey(KEY_LOCATION, "PEM");
        PublicKey second = new PublicKey(KEY_LOCATION, "PEM");
        JsonNode document = document(first, first.deepCopy(), second);

        // The copy merges into its original component without merging the two distinct keys.
        assertThat(document.required("components").size()).isEqualTo(2);
        assertThat(
                        components(document)
                                .map(component -> component.required("bom-ref").asText())
                                .toList())
                .containsExactlyInAnyOrder(first.getUuid().toString(), second.getUuid().toString());
        for (JsonNode component : document.required("components")) {
            assertOccurrence(component, KEY_LOCATION);
            assertThat(component.required("name").asText())
                    .isEqualTo("public-key@" + component.required("bom-ref").asText());
        }
    }

    @Test
    void onlySuppliedPublicKeyIdentitiesGroupIndependentDetections() throws Exception {
        // Even a UUID-shaped identity belongs to a different namespace from an occurrence UUID.
        PublicKey anonymous = new PublicKey(KEY_LOCATION, "DER", null, PUBLIC_KEY_DER);
        PublicKey blank = new PublicKey(KEY_LOCATION, "DER", null, PUBLIC_KEY_DER, " ");
        PublicKey identified =
                new PublicKey(
                        KEY_LOCATION, "DER", null, PUBLIC_KEY_DER, anonymous.getUuid().toString());
        PublicKey other = new PublicKey(KEY_LOCATION, "DER", null, PUBLIC_KEY_DER, "other");
        PrivateKey first = new PrivateKey(identified);
        PrivateKey second = new PrivateKey(identified);

        // Identical evidence and public bytes do not establish an identity.
        JsonNode report = document(anonymous, blank, identified, other, first, second);
        assertThat(components(report).map(component -> component.required("bom-ref").asText()))
                .containsExactlyInAnyOrder(
                        anonymous.getUuid().toString(), blank.getUuid().toString(),
                        identified.getUuid().toString(), other.getUuid().toString(),
                        first.getUuid().toString(), second.getUuid().toString());
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void mergesIdentifiedKeysAcrossFilesAndFillsMissingFacts(Version version) throws Exception {
        // The second detection decodes the key. An exact copy contributes no extra occurrence.
        String identity = Sha256Fingerprint.of(PUBLIC_KEY_DER).hex();
        PublicKey first = new PublicKey(KEY_LOCATION, null, null, null, identity);
        DetectionLocation location = new DetectionLocation("keys/decoded.der");
        PublicKey decoded =
                new PublicKey(location, "DER", new Ed25519(location), PUBLIC_KEY_DER, identity);
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(first));
        output.add(List.of(decoded, decoded.deepCopy()));

        // Both files contribute evidence, but only the first UUID is a reference in the report.
        JsonNode report = document(output);
        assertThat(report.findValues("relatedCryptoMaterialProperties")).hasSize(1);
        JsonNode key = key(report, "public-key");
        assertThat(key.required("bom-ref").asText()).isEqualTo(first.getUuid().toString());
        assertThat(key.required("name").asText()).isEqualTo("public-key@id:" + identity);
        assertThat(key.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactly(KEY_LOCATION.filePath(), location.filePath());

        // The fingerprint is available only in the 1.7 schema.
        JsonNode properties = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertThat(properties.required("format").asText()).isEqualTo("DER");
        assertThat(Base64.getDecoder().decode(properties.required("value").asText()))
                .containsExactly(PUBLIC_KEY_DER);
        if (version == Version.VERSION_17) {
            assertThat(properties.at("/fingerprint/content").asText()).isEqualTo(identity);
        } else {
            assertThat(properties.has("fingerprint")).isFalse();
        }

        // The direct dependency and algorithmRef must identify the same algorithm.
        JsonNode algorithm =
                components(report)
                        .filter(component -> "Ed25519".equals(component.required("name").asText()))
                        .findFirst()
                        .orElseThrow();
        assertAlgorithmReference(report, key, algorithm);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void conflictingKeyFactsStayAbsentOnLaterObservations(Version version) throws Exception {
        // A later matching observation cannot settle a disagreement between two decoders.
        PublicKey der =
                new PublicKey(
                        KEY_LOCATION, "DER", new Ed25519(KEY_LOCATION), PUBLIC_KEY_DER, "shared");
        DetectionLocation location = new DetectionLocation("keys/other.pem");
        PublicKey other =
                new PublicKey(
                        location,
                        "PEM",
                        new RSA(location),
                        PUBLIC_KEY_PEM.getBytes(StandardCharsets.UTF_8),
                        "shared");
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(der, other, der.deepCopy()));

        // Keep both algorithm dependencies, without claiming either one as the key algorithm.
        JsonNode report = document(output);
        assertThat(report.findValues("relatedCryptoMaterialProperties")).hasSize(1);
        JsonNode key = key(report, "public-key");
        JsonNode properties = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertThat(properties.has("format")).isFalse();
        assertThat(properties.has("value")).isFalse();
        assertThat(properties.has("algorithmRef")).isFalse();
        assertThat(properties.has("relatedCryptographicAssets")).isFalse();
        assertThat(dependencies(report, key).getFirst().required("dependsOn").size()).isEqualTo(2);
        if (version == Version.VERSION_17) {
            assertThat(properties.at("/fingerprint/content").asText())
                    .isEqualTo(Sha256Fingerprint.of(PUBLIC_KEY_DER).hex());
        }
    }

    @Test
    void differentKeyKindsHaveSeparateComponentReferences() throws Exception {
        // Both key kinds can be emitted after a recast without sharing a bom-ref.
        PublicKey publicKey = new PublicKey(KEY_LOCATION, "PEM");
        PrivateKey privateKey = new PrivateKey(publicKey);
        JsonNode document = document(publicKey, privateKey);

        // Each component uses the UUID of its own key kind.
        assertThat(document.required("components").size()).isEqualTo(2);
        assertThat(
                        components(document)
                                .map(component -> component.required("bom-ref").asText())
                                .toList())
                .containsExactlyInAnyOrder(
                        publicKey.getUuid().toString(), privateKey.getUuid().toString())
                .doesNotHaveDuplicates();
    }

    @Test
    void writesMatchingDerContentAfterScannerNormalization() throws Exception {
        // A detector unwraps PEM to complete SubjectPublicKeyInfo bytes without identifying its
        // OID.
        String pemBody =
                PUBLIC_KEY_PEM
                        .replace("-----BEGIN PUBLIC KEY-----", "")
                        .replace("-----END PUBLIC KEY-----", "")
                        .replaceAll("\\s", "");
        byte[] fromPem = Base64.getDecoder().decode(pemBody);
        byte[] fromDer = PUBLIC_KEY_DER.clone();
        assertThat(fromPem).containsExactly(fromDer);
        PublicKey pemKey = new PublicKey(KEY_LOCATION, "DER", null, fromPem);
        PublicKey derKey = new PublicKey(KEY_LOCATION, "DER", null, fromDer);

        // The scanner reports DER for both normalized inputs; output preserves that choice.
        for (PublicKey input : List.of(pemKey, derKey)) {
            JsonNode document = document(input.deepCopy());
            JsonNode key = key(document, "public-key");
            JsonNode properties = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
            assertOccurrence(key, KEY_LOCATION);
            assertThat(properties.required("format").asText()).isEqualTo("DER");
            assertThat(properties.required("value").asText()).isEqualTo(pemBody);
            assertThat(properties.at("/fingerprint/alg").asText()).isEqualTo("SHA-256");
            assertThat(properties.at("/fingerprint/content").asText())
                    .isEqualTo("06e3fd8fda29bb60ab59557de61edb0aecdb231134be30e75b455f8e1b792fa9");
            assertThat(Base64.getDecoder().decode(properties.required("value").asText()))
                    .containsExactly(fromDer);
            assertThat(properties.has("algorithmRef")).isFalse();
            assertThat(dependencies(document, key)).isEmpty();
            assertThat(document.required("components").size()).isEqualTo(1);
        }
    }

    @ParameterizedTest
    @MethodSource("publicKeyRepresentations")
    void preservesScannerSuppliedPublicKeyContent(String keyFormat, byte[] content)
            throws Exception {
        // The scanner owns the content representation, including formats unknown to the mapper.
        PublicKey input = new PublicKey(KEY_LOCATION, keyFormat, null, content);
        JsonNode document = document(input.deepCopy());

        // Only the transport encoding changes; no format is inferred or overwritten.
        JsonNode key = key(document, "public-key");
        JsonNode properties = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        if (keyFormat == null) {
            assertThat(properties.has("format")).isFalse();
        } else {
            assertThat(properties.required("format").asText()).isEqualTo(keyFormat);
        }
        assertThat(Base64.getDecoder().decode(properties.required("value").asText()))
                .containsExactly(content);
        if (!"DER".equals(keyFormat)) {
            assertThat(properties.has("fingerprint")).isFalse();
        }
        assertThat(properties.has("algorithmRef")).isFalse();
        assertThat(dependencies(document, key)).isEmpty();
        assertOccurrence(key, KEY_LOCATION);
    }

    static Stream<Arguments> publicKeyRepresentations() {
        return Stream.of(
                Arguments.of("DER", PUBLIC_KEY_DER),
                Arguments.of("PEM", PUBLIC_KEY_PEM.getBytes(StandardCharsets.UTF_8)),
                Arguments.of(
                        "OpenSSH",
                        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINdamAGCsQq31Uv+08lkBzoO4XLz2qYjJa8CGmj3B1Ea"
                                .getBytes(StandardCharsets.UTF_8)),
                Arguments.of("vendor/custom-key", new byte[] {0x00, 0x01, (byte) 0xff}),
                Arguments.of(null, PUBLIC_KEY_DER));
    }

    @ParameterizedTest
    @MethodSource("parameterizedAlgorithms")
    void referencesTheEmittedAlgorithmAndPreservesItsParameters(
            Algorithm algorithm, String name, String parameters) throws Exception {
        // An existing algorithm and both keys must share the same canonical emitted component.
        PublicKey publicKey = new PublicKey(KEY_LOCATION, "PEM", algorithm);
        PrivateKey privateKey =
                new PrivateKey(KEY_LOCATION, "OpenSSH", (IAlgorithm) algorithm.deepCopy());
        JsonNode document = document(algorithm.deepCopy(), publicKey, privateKey);

        // Key evidence stays independent, and both reference fields use the algorithm's bom-ref.
        assertThat(document.required("components").size()).isEqualTo(3);
        JsonNode emittedAlgorithm =
                components(document)
                        .filter(component -> name.equals(component.path("name").asText()))
                        .findFirst()
                        .orElseThrow();
        assertOccurrence(emittedAlgorithm, ALGORITHM_LOCATION);
        assertThat(
                        emittedAlgorithm
                                .at("/cryptoProperties/algorithmProperties/parameterSetIdentifier")
                                .asText())
                .isEqualTo(parameters);
        for (String type : List.of("public-key", "private-key")) {
            JsonNode key = key(document, type);
            assertOccurrence(key, KEY_LOCATION);

            // Compare each key's format against its original detector metadata.
            String expectedFormat;
            if (type.equals("public-key")) {
                expectedFormat = "PEM";
            } else {
                expectedFormat = "OpenSSH";
            }
            assertThat(key.at("/cryptoProperties/relatedCryptoMaterialProperties/format").asText())
                    .isEqualTo(expectedFormat);
            assertAlgorithmReference(document, key, emittedAlgorithm);
            assertThat(key.at("/cryptoProperties/relatedCryptoMaterialProperties").has("value"))
                    .isFalse();
        }
    }

    static Stream<Arguments> parameterizedAlgorithms() {
        return Stream.of(
                Arguments.of(new RSA(2048, ALGORITHM_LOCATION), "RSA-2048", "2048"),
                Arguments.of(new MLDSA(65, ALGORITHM_LOCATION), "ML-DSA-65", "65"),
                Arguments.of(new MLKEM(768, ALGORITHM_LOCATION), "ML-KEM-768", "768"));
    }

    @ParameterizedTest
    @MethodSource("algorithmOnlyKeys")
    void preservesTheAlgorithmOnlyApi(Key input, String type) throws Exception {
        // Existing construction paths still emit a key and its algorithm, including copied keys.
        JsonNode document = document(input.deepCopy());
        JsonNode key = key(document, type);
        JsonNode algorithm =
                components(document)
                        .filter(component ->
                                "algorithm"
                                        .equals(
                                                component
                                                        .at("/cryptoProperties/assetType")
                                                        .asText()))
                        .findFirst()
                        .orElseThrow();

        // The new reference agrees with the existing dependency; optional metadata remains absent.
        assertThat(document.required("components").size()).isEqualTo(2);
        assertOccurrence(key, ALGORITHM_LOCATION);
        assertAlgorithmReference(document, key, algorithm);
        JsonNode properties = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertThat(properties.has("format")).isFalse();
        assertThat(properties.has("value")).isFalse();
    }

    static Stream<Arguments> algorithmOnlyKeys() {
        return Stream.of(
                Arguments.of(
                        new PublicKey((PublicKeyEncryption) new RSA(ALGORITHM_LOCATION)),
                        "public-key"),
                Arguments.of(
                        new PrivateKey((PublicKeyEncryption) new RSA(ALGORITHM_LOCATION)),
                        "private-key"),
                Arguments.of(new PublicKey(new MLDSA(ALGORITHM_LOCATION)), "public-key"),
                Arguments.of(new PrivateKey(new MLDSA(ALGORITHM_LOCATION)), "private-key"),
                Arguments.of(new Key(new RSA(ALGORITHM_LOCATION)), "key"),
                Arguments.of(new Key(new AES(ALGORITHM_LOCATION)), "key"),
                Arguments.of(new Key(new MLKEM(ALGORITHM_LOCATION)), "key"),
                Arguments.of(new SecretKey(new MLKEM(ALGORITHM_LOCATION)), "secret-key"),
                Arguments.of(new SecretKey(new AES(ALGORITHM_LOCATION)), "secret-key"));
    }

    @Test
    void privateKeysOmitContentEvenWhenRecastFromAPublicKey() throws Exception {
        // Recasting keeps key metadata without retaining the public key's serializable content.
        PrivateKey privateKey =
                new PrivateKey(
                        new PublicKey(
                                KEY_LOCATION,
                                "PEM",
                                null,
                                PUBLIC_KEY_PEM.getBytes(StandardCharsets.UTF_8)));
        JsonNode document = document(privateKey.deepCopy());

        // A private key only reports its original format and occurrence.
        JsonNode key = key(document, "private-key");
        JsonNode properties = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertOccurrence(key, KEY_LOCATION);
        assertThat(properties.required("format").asText()).isEqualTo("PEM");
        assertThat(properties.has("value")).isFalse();
        assertThat(properties.has("algorithmRef")).isFalse();
    }

    @Test
    void doesNotUseEnvelopeEncryptionAsTheUnknownKeyAlgorithm() throws Exception {
        // The envelope's encryption and its contained key can have identical file evidence.
        JsonNode document =
                document(new PrivateKey(KEY_LOCATION, "PEM"), new AES(256, KEY_LOCATION));

        // Encryption evidence must not turn into an assertion about the contained key's algorithm.
        JsonNode key = key(document, "private-key");
        assertThat(document.required("components").size()).isEqualTo(2);
        assertThat(key.at("/cryptoProperties/relatedCryptoMaterialProperties").has("algorithmRef"))
                .isFalse();
        assertThat(dependencies(document, key)).isEmpty();
    }

    private JsonNode document(INode... nodes) throws Exception {
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(nodes));
        return document(output);
    }

    private JsonNode document(CBOMOutputFile output) throws Exception {
        // Validate the serialized report against the requested schema.
        Version version = output.getOptions().specVersion();
        String serialized = BomGeneratorFactory.createJson(version, output.getBom()).toJsonString();
        assertThat(new JsonParser().validate(serialized, version)).isEmpty();
        return json.readTree(serialized);
    }

    private Stream<JsonNode> components(JsonNode document) {
        return StreamSupport.stream(document.required("components").spliterator(), false);
    }

    private JsonNode key(JsonNode document, String type) {
        return components(document)
                .filter(component ->
                        type.equals(
                                component
                                        .at(
                                                "/cryptoProperties/relatedCryptoMaterialProperties/type")
                                        .asText()))
                .findFirst()
                .orElseThrow();
    }

    private List<JsonNode> dependencies(JsonNode document, JsonNode key) {
        return StreamSupport.stream(document.path("dependencies").spliterator(), false)
                .filter(dependency -> dependency.path("ref").equals(key.required("bom-ref")))
                .toList();
    }

    private void assertAlgorithmReference(JsonNode document, JsonNode key, JsonNode algorithm) {
        // Both reference paths must resolve to the same component that actually appears in the BOM.
        String ref = algorithm.required("bom-ref").asText();
        assertThat(
                        key.at("/cryptoProperties/relatedCryptoMaterialProperties/algorithmRef")
                                .asText())
                .isEqualTo(ref);
        List<JsonNode> dependencies = dependencies(document, key);
        assertThat(dependencies).hasSize(1);
        assertThat(dependencies.getFirst().required("dependsOn"))
                .isEqualTo(json.createArrayNode().add(ref));
    }

    private void assertOccurrence(JsonNode component, DetectionLocation location) {
        // Compare complete occurrence objects so absent coordinates differ from column zero.
        var occurrence = json.createObjectNode().put("location", location.filePath());
        if (location.lineNumber() != null) {
            occurrence.put("line", location.lineNumber());
            occurrence.put("offset", location.offSet());
        }
        assertThat(component.at("/evidence/occurrences"))
                .isEqualTo(json.createArrayNode().add(occurrence));
    }
}
