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
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ibm.mapper.mapper.asn1.Asn1DigestMapper;
import com.ibm.mapper.mapper.asn1.Asn1SignatureMapper;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.NonceLength;
import com.ibm.mapper.model.PasswordLength;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.Seed;
import com.ibm.mapper.model.TagLength;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.mapper.model.material.TokenMaterial;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.stream.StreamSupport;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;

class CryptographyMaterialTest {
    private static final DetectionLocation DOC = new DetectionLocation("signed/doc.p7s");
    private static final DetectionLocation COPY = new DetectionLocation("copy/doc.p7s");
    private static final String MATERIAL = "/cryptoProperties/relatedCryptoMaterialProperties";
    private final ObjectMapper json = new ObjectMapper();
    @TempDir Path directory;

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsTheCmsContentDigestSeparateFromPssParameters(Version version) throws Exception {
        // Deliberately supply different declarations to catch substitution between the fields.
        var hash = new Asn1DigestMapper().parse("2.16.840.1.101.3.4.2.3", DOC).orElseThrow();
        var content = DigestMaterial.builder(DOC).identity("doc").algorithm(hash).build();
        var signatures = new Asn1SignatureMapper();
        String pss = "1.2.840.113549.1.1.10";
        var declared = signatures.mapCms(pss, "2.16.840.1.101.3.4.2.1", DOC).node().orElseThrow();
        var mask =
                signatures.mapMaskGenAlgorithm(
                        "1.2.840.113549.1.1.8", "2.16.840.1.101.3.4.2.2", DOC);
        declared.put(mask.node().orElseThrow());
        var missing = signatures.mapCms(pss, null, DOC);

        // Only one signer supplied a readable hash parameter.
        var first = SignatureMaterial.builder(DOC).identity("first").algorithm(declared).build();
        var second =
                SignatureMaterial.builder(DOC)
                        .identity("second")
                        .algorithm(missing.node().orElseThrow())
                        .build();
        first.addDigest(content);
        second.addDigest(content);

        // Both signers reference the content digest independently of the PSS hash dependency.
        JsonNode report = document(output(version, first, second, content));
        assertMaterial(report, "digest@id:doc", "SHA-512");
        assertMaterial(
                report,
                "signature@id:first",
                "RSA-PSS-SHA-256-MGF1",
                link("digest", "digest@id:doc"));
        assertMaterial(report, "signature@id:second", "RSA-PSS", link("digest", "digest@id:doc"));
        assertDependencies(
                report,
                "RSA-PSS-SHA-256-MGF1",
                List.of(ref(report, "SHA-256"), ref(report, "MGF1")));
        assertDependencies(report, "MGF1", List.of(ref(report, "SHA-384")));
        assertDependencies(report, "RSA-PSS", List.of());
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void distinguishesDocumentSignerTimestampAuthorityAndCertificateSignature(Version version)
            throws Exception {
        var signer =
                Certificate.builder(DOC)
                        .identity("signer")
                        .subjectPublicKey(new PublicKey(DOC, "DER"))
                        .signatureAlgorithm(ecdsa(256))
                        .build();
        var authority = Certificate.builder(DOC).identity("tsa").build();
        var content =
                DigestMaterial.builder(DOC)
                        .identity("doc")
                        .algorithm(new SHA2(512, DOC))
                        .size(512)
                        .build();
        var signature =
                SignatureMaterial.builder(DOC)
                        .identity("doc")
                        .format("CMS")
                        .algorithm(ecdsa(512))
                        .build();
        var token = TokenMaterial.builder(DOC).identity("doc").build();
        var imprint =
                DigestMaterial.builder(DOC)
                        .identity("imprint")
                        .algorithm(new SHA2(256, DOC))
                        .build();
        var tokenSignature =
                SignatureMaterial.builder(DOC).identity("tsa").algorithm(ecdsa(384)).build();
        var tokenDigest =
                DigestMaterial.builder(DOC).identity("tsa").algorithm(new SHA2(384, DOC)).build();
        signature.addDigest(content);
        signature.addSigner(signer);
        signature.addTimestamp(token);
        token.addMessageImprint(imprint);
        token.addSignature(tokenSignature);
        tokenSignature.addDigest(tokenDigest);
        tokenSignature.addSigner(authority);

        JsonNode control = document(output(version, signer.deepCopy()));
        assertThat(control.findValues("relatedCryptoMaterialProperties"))
                .extracting(p -> p.required("type").asText())
                .containsExactly("public-key");
        JsonNode report =
                document(
                        output(
                                version,
                                signature,
                                content,
                                signer,
                                token,
                                imprint,
                                tokenSignature,
                                tokenDigest,
                                authority));
        assertThat(report.findValues("relatedCryptoMaterialProperties")).hasSize(7);
        assertThat(
                        component(report, "certificate@id:signer")
                                .at(
                                        "/cryptoProperties/certificateProperties/signatureAlgorithmRef"))
                .isEqualTo(ref(report, "ECDSA-SHA-256"));
        assertThat(
                        component(report, "signature@id:doc")
                                .at("/evidence/occurrences")
                                .findValuesAsText("location"))
                .containsExactly("signed/doc.p7s");
        assertThat(component(report, "signature@id:doc").at(MATERIAL).required("format").asText())
                .isEqualTo("CMS");
        assertThat(component(report, "signature@id:doc").at(MATERIAL).has("size")).isFalse();
        assertThat(component(report, "digest@id:doc").at(MATERIAL).required("size").asInt())
                .isEqualTo(512);

        // A signature, a digest and a token sharing one identity stay separate components.
        assertMaterial(
                report,
                "signature@id:doc",
                "ECDSA-SHA-512",
                link("digest", "digest@id:doc"),
                link("signer", "certificate@id:signer"),
                link("timestamp", "token@id:doc"));
        assertMaterial(report, "digest@id:doc", "SHA-512");
        assertMaterial(
                report,
                "token@id:doc",
                null,
                link("digest", "digest@id:imprint"),
                link("signature", "signature@id:tsa"));
        assertMaterial(report, "digest@id:imprint", "SHA-256");
        assertMaterial(
                report,
                "signature@id:tsa",
                "ECDSA-SHA-384",
                link("digest", "digest@id:tsa"),
                link("signer", "certificate@id:tsa"));
        assertMaterial(report, "digest@id:tsa", "SHA-384");
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void unionsEvidenceAndLinksAcrossFilesAndResolvesOnlyReportedTargets(Version version)
            throws Exception {
        var first = SignatureMaterial.builder(DOC).identity("doc").build();
        var second =
                SignatureMaterial.builder(COPY)
                        .identity("doc")
                        .algorithm(ecdsa(512))
                        .format("CMS")
                        .build();
        first.addProperty("example:signer", "one");
        first.addProperty("example:source", "cms");
        second.addProperty("example:signer", "two");
        second.addProperty("example:source", "cms");
        first.addSigner(Certificate.builder(DOC).identity("signer").build());
        var firstToken = TokenMaterial.builder(DOC).identity("first").build();
        var tokenCopy = TokenMaterial.builder(COPY).identity("first").build();
        first.addTimestamp(firstToken);
        first.addDigest(DigestMaterial.builder(DOC).identity("missing").build());
        second.addTimestamp(tokenCopy);
        second.addTimestamp(TokenMaterial.builder(COPY).identity("second").build());
        second.addSigner(Certificate.builder(COPY).identity("missing").build());

        var output = output(version, Certificate.builder(COPY).identity("signer").build(), first);
        assertMaterial(
                document(output),
                "signature@id:doc",
                null,
                link("signer", "certificate@id:signer"));
        output.add(
                List.of(
                        second,
                        tokenCopy,
                        firstToken,
                        TokenMaterial.builder(DOC).identity("second").build()));
        output.getBom();
        JsonNode report = document(output);
        JsonNode kept = component(report, "signature@id:doc");
        assertThat(kept.required("bom-ref").asText()).isEqualTo(first.getUuid().toString());
        assertThat(kept.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactlyInAnyOrder("signed/doc.p7s", "copy/doc.p7s");

        // Each distinct pair appears once, in first-seen order, and only on the material.
        assertThat(kept.required("properties"))
                .extracting(p -> p.required("name").asText() + "=" + p.required("value").asText())
                .containsExactly("example:signer=one", "example:source=cms", "example:signer=two");
        assertThat(component(report, "certificate@id:signer").has("properties")).isFalse();
        assertThat(component(report, "token@id:first").has("properties")).isFalse();
        assertThat(component(report, "ECDSA-SHA-512").has("properties")).isFalse();
        assertThat(kept.at(MATERIAL).required("format").asText()).isEqualTo("CMS");
        assertThat(ref(report, "token@id:first").asText())
                .isEqualTo(tokenCopy.getUuid().toString());
        assertThat(report.toString())
                .doesNotContain(
                        "missing", second.getUuid().toString(), firstToken.getUuid().toString());
        assertMaterial(
                report,
                "signature@id:doc",
                "ECDSA-SHA-512",
                link("signer", "certificate@id:signer"),
                link("timestamp", "token@id:first"),
                link("timestamp", "token@id:second"));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void copiesCyclesWithoutFollowingOrAddingTheTargets(Version version) throws Exception {
        var signature = SignatureMaterial.builder(DOC).build();
        var token = TokenMaterial.builder(DOC).build();
        signature.addTimestamp(token);
        token.addSignature(signature);
        var output = output(version, signature.deepCopy());
        String signatureName = "signature@" + signature.getUuid();
        String tokenName = "token@" + token.getUuid();
        JsonNode initial = document(output);
        assertThat(initial.required("components").size()).isOne();
        assertThat(component(initial, signatureName).at(MATERIAL))
                .isEqualTo(json.createObjectNode().put("type", "signature"));
        assertMaterial(initial, signatureName, null);

        // A UUID-shaped supplied identity must not capture the anonymous occurrence.
        output.add(
                List.of(
                        token.deepCopy(),
                        signature,
                        SignatureMaterial.builder(DOC)
                                .identity(signature.getUuid().toString())
                                .build()));
        JsonNode report = document(output);
        assertThat(report.required("components").size()).isEqualTo(3);
        assertMaterial(report, signatureName, null, link("timestamp", tokenName));
        assertMaterial(report, tokenName, null, link("signature", signatureName));
        assertMaterial(report, "signature@id:" + signature.getUuid(), null);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void resolvesFreshSubjectKeysToTheRetainedKeyAndKeepsStandaloneSigners(Version version)
            throws Exception {
        var original = new PublicKey(DOC, "DER");
        var duplicate = new PublicKey(COPY, "DER");
        var standalone = new PublicKey(COPY, "DER");
        var signature = SignatureMaterial.builder(DOC).identity("doc").build();
        signature.addSigner(duplicate);
        signature.addSigner(standalone);
        signature.addSigner(new PublicKey(COPY, "DER"));
        var output =
                output(
                        version,
                        signature.deepCopy(),
                        standalone,
                        Certificate.builder(DOC)
                                .identity("signer")
                                .subjectPublicKey(original)
                                .build());
        String standaloneName = "public-key@" + standalone.getUuid();
        assertMaterial(document(output), "signature@id:doc", null, link("signer", standaloneName));

        output.add(
                List.of(
                        Certificate.builder(COPY)
                                .identity("signer")
                                .subjectPublicKey(duplicate)
                                .build()));
        String originalName = "public-key@" + original.getUuid();
        JsonNode report = document(output);
        assertThat(report.toString()).doesNotContain(duplicate.getUuid().toString());
        assertMaterial(
                report,
                "signature@id:doc",
                null,
                link("signer", originalName),
                link("signer", standaloneName));
        // Adding the merged key again on its own must not redirect an existing signer link.
        output.add(List.of(duplicate.deepCopy()));
        JsonNode readded = document(output);
        assertMaterial(
                readded,
                "signature@id:doc",
                null,
                link("signer", originalName),
                link("signer", standaloneName));

        // The standalone copy gets its own component, which no link points to.
        String duplicateName = "public-key@" + duplicate.getUuid();
        assertThat(readded.required("components"))
                .extracting(component -> component.required("name").asText())
                .containsExactlyInAnyOrder(
                        "signature@id:doc",
                        "certificate@id:signer",
                        originalName,
                        standaloneName,
                        duplicateName);
        List<String> targets = new ArrayList<>();
        readded.findValues("dependsOn")
                .forEach(dependsOn -> dependsOn.forEach(ref -> targets.add(ref.asText())));
        assertThat(targets).doesNotContain(duplicate.getUuid().toString());

        // Both model UUIDs now designate the same signer.
        signature.addSigner(original);
        output.add(List.of(signature));
        assertMaterial(
                document(output),
                "signature@id:doc",
                null,
                link("signer", originalName),
                link("signer", standaloneName));
    }

    @ParameterizedTest
    @CsvSource({
        "VERSION_16, true, true",
        "VERSION_16, true, false",
        "VERSION_16, false, true",
        "VERSION_16, false, false",
        "VERSION_17, true, true",
        "VERSION_17, true, false",
        "VERSION_17, false, true",
        "VERSION_17, false, false"
    })
    void resolvesSignersThroughKeysJoinedByALaterIdentity(
            Version version, boolean keyFirst, boolean readEarly) throws Exception {
        // The first certificate occurrence does not know its subject key's identity yet.
        var subject = new PublicKey(DOC, "DER");
        var partial = Certificate.builder(DOC).identity("cert").subjectPublicKey(subject).build();
        var signature = SignatureMaterial.builder(DOC).identity("doc").build();
        signature.addSigner(subject);
        var standalone = new PublicKey(COPY, "DER", null, null, "shared");
        var output = output(version);
        if (keyFirst) {
            output.add(List.of(standalone));
        }
        output.add(List.of(partial, signature));

        // An earlier read records the signer edge, which must then move to the retained key.
        if (readEarly) {
            document(output);
        }

        // A later occurrence supplies the identity, which joins the subject and standalone keys.
        var full =
                Certificate.builder(COPY)
                        .identity("cert")
                        .subjectPublicKey(new PublicKey(COPY, "DER", null, null, "shared"))
                        .build();
        output.add(List.of(full, standalone));
        JsonNode report = document(output);
        assertThat(report.findValues("relatedCryptoMaterialProperties"))
                .extracting(properties -> properties.required("type").asText())
                .containsExactlyInAnyOrder("public-key", "signature");
        assertMaterial(report, "signature@id:doc", null, link("signer", "public-key@id:shared"));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void fillsMissingFieldsAndPermanentlyDropsConflictsWithoutLosingDependencies(Version version)
            throws Exception {
        var absent = DigestMaterial.builder(DOC).identity("same").build();
        var known =
                DigestMaterial.builder(COPY)
                        .identity("same")
                        .size(512)
                        .format("CMS")
                        .algorithm(new SHA2(512, COPY))
                        .build();
        var conflict =
                DigestMaterial.builder(DOC)
                        .identity("same")
                        .size(256)
                        .format("DER")
                        .algorithm(new SHA2(256, DOC))
                        .build();
        var output = output(version, absent, known, absent.deepCopy());
        String name = "digest@id:same";
        JsonNode initial = document(output);
        assertMaterial(initial, name, "SHA-512");
        assertThat(component(initial, name).at(MATERIAL).required("size").asInt()).isEqualTo(512);
        assertThat(component(initial, name).at(MATERIAL).required("format").asText())
                .isEqualTo("CMS");
        output.add(List.of(conflict, known.deepCopy()));
        JsonNode report = document(output);
        assertThat(component(report, name).at(MATERIAL))
                .isEqualTo(json.createObjectNode().put("type", "digest"));
        assertDependencies(report, name, List.of(ref(report, "SHA-512"), ref(report, "SHA-256")));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void dropsOnlyTheFieldThatConflicts(Version version) throws Exception {
        // Each identity gets a second occurrence that disagrees on exactly one field.
        var output =
                output(
                        version,
                        signature(DOC, "size", 512, "CMS", 512),
                        signature(COPY, "size", 256, "CMS", 512),
                        signature(DOC, "format", 512, "CMS", 512),
                        signature(COPY, "format", 512, "PKCS7", 512),
                        signature(DOC, "algorithm", 512, "CMS", 512),
                        signature(COPY, "algorithm", 512, "CMS", 384));
        JsonNode report = document(output);
        JsonNode sha512 = ref(report, "ECDSA-SHA-512");

        // The other two fields survive on every component.
        JsonNode sizeConflict = component(report, "signature@id:size").at(MATERIAL);
        assertThat(sizeConflict.has("size")).isFalse();
        assertThat(sizeConflict.required("format").asText()).isEqualTo("CMS");
        assertThat(sizeConflict.required("algorithmRef")).isEqualTo(sha512);
        JsonNode formatConflict = component(report, "signature@id:format").at(MATERIAL);
        assertThat(formatConflict.has("format")).isFalse();
        assertThat(formatConflict.required("size").asInt()).isEqualTo(512);
        assertThat(formatConflict.required("algorithmRef")).isEqualTo(sha512);
        JsonNode algorithmConflict = component(report, "signature@id:algorithm").at(MATERIAL);
        assertThat(algorithmConflict.has("algorithmRef")).isFalse();
        assertThat(algorithmConflict.required("size").asInt()).isEqualTo(512);
        assertThat(algorithmConflict.required("format").asText()).isEqualTo("CMS");

        // Each component still depends on every algorithm its occurrences named.
        assertMaterial(report, "signature@id:size", "ECDSA-SHA-512");
        assertMaterial(report, "signature@id:format", "ECDSA-SHA-512");
        assertDependencies(
                report, "signature@id:algorithm", List.of(sha512, ref(report, "ECDSA-SHA-384")));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void preservesExistingLengthCredentialAndKeyOutput(Version version) throws Exception {
        var kdf = new PBKDF2(DOC);
        kdf.put(new SaltLength(128, DOC));
        kdf.put(new PasswordLength(32, DOC));
        var key = new Key(new AES(128, DOC));
        var secretKey = new SecretKey(new AES(256, DOC));
        JsonNode report =
                document(
                        output(
                                version,
                                kdf,
                                new InitializationVectorLength(96, DOC),
                                new NonceLength(96, DOC),
                                new TagLength(128, DOC),
                                new Seed(128, DOC),
                                new Credential("Password", "config", 1),
                                key,
                                secretKey));
        assertThat(report.findValues("relatedCryptoMaterialProperties"))
                .map(properties ->
                        ((ObjectNode) properties.deepCopy()).without("relatedCryptographicAssets"))
                .containsExactlyInAnyOrder(
                        json.createObjectNode().put("type", "salt").put("size", 128),
                        json.createObjectNode().put("type", "password").put("size", 32),
                        json.createObjectNode()
                                .put("type", "initialization-vector")
                                .put("size", 96),
                        json.createObjectNode().put("type", "nonce").put("size", 96),
                        json.createObjectNode().put("type", "credential"),
                        json.createObjectNode()
                                .put("type", "key")
                                .set("algorithmRef", ref(report, "AES-128")),
                        json.createObjectNode()
                                .put("type", "secret-key")
                                .set("algorithmRef", ref(report, "AES-256")));

        // Keys keep their UUID as name suffix and reference, and link only to their algorithm.
        String keyName = "key@" + key.getUuid();
        String secretKeyName = "secret-key@" + secretKey.getUuid();
        assertThat(ref(report, keyName).asText()).isEqualTo(key.getUuid().toString());
        assertThat(ref(report, secretKeyName).asText()).isEqualTo(secretKey.getUuid().toString());
        assertMaterial(report, keyName, "AES-128");
        assertMaterial(report, secretKeyName, "AES-256");

        // Lengths keep their prefixes, evidence and the dependency from the consuming algorithm.
        List<JsonNode> inputs = new ArrayList<>();
        for (JsonNode component : report.required("components")) {
            String type = component.at(MATERIAL).path("type").asText();
            if (!List.of("salt", "password", "initialization-vector", "nonce").contains(type)) {
                continue;
            }
            String prefix = type.equals("initialization-vector") ? "iv" : type;
            assertThat(component.required("name").asText())
                    .isEqualTo(prefix + "@" + component.required("bom-ref").asText());
            assertThat(component.at("/evidence/occurrences").findValuesAsText("location"))
                    .containsExactly("signed/doc.p7s");
            if (type.equals("salt") || type.equals("password")) {
                inputs.add(component.required("bom-ref"));
            }
        }
        assertDependencies(report, "PBKDF2", inputs);
    }

    private ECDSA ecdsa(int bits) {
        ECDSA signature = new ECDSA(DOC);
        signature.put(new SHA2(bits, DOC));
        return signature;
    }

    private SignatureMaterial signature(
            DetectionLocation location, String identity, int size, String format, int bits) {
        return SignatureMaterial.builder(location)
                .identity(identity)
                .size(size)
                .format(format)
                .algorithm(ecdsa(bits))
                .build();
    }

    private CBOMOutputFile output(Version version, INode... nodes) {
        return new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                .createOutputFormat(List.of(nodes));
    }

    private JsonNode document(CBOMOutputFile output) throws Exception {
        var file = directory.resolve("cbom.json").toFile();
        output.saveTo(file);
        JsonNode report = json.readTree(file);
        Version version = output.getOptions().specVersion();
        assertThat(new JsonParser().validate(report, version)).isEmpty();
        if (version == Version.VERSION_16) {
            assertThat(report.findValues("relatedCryptographicAssets")).isEmpty();
        }
        return report;
    }

    private JsonNode component(JsonNode report, String name) {
        List<JsonNode> matches =
                StreamSupport.stream(report.required("components").spliterator(), false)
                        .filter(component -> component.required("name").asText().equals(name))
                        .toList();
        assertThat(matches).as(name).hasSize(1);
        return matches.getFirst();
    }

    private JsonNode ref(JsonNode report, String name) {
        return component(report, name).required("bom-ref");
    }

    private record ExpectedReference(String type, String name) {}

    private ExpectedReference link(String type, String name) {
        return new ExpectedReference(type, name);
    }

    private void assertMaterial(
            JsonNode report, String name, String algorithm, ExpectedReference... references) {
        JsonNode component = component(report, name);
        assertThat(component.at("/cryptoProperties/assetType").asText())
                .isEqualTo("related-crypto-material");
        JsonNode properties = component.at(MATERIAL);
        assertThat(properties.required("type").asText())
                .isEqualTo(name.substring(0, name.indexOf('@')));
        assertThat(properties.has("value")).isFalse();
        List<ExpectedReference> expected = new ArrayList<>(Arrays.asList(references));
        if (algorithm == null) {
            assertThat(properties.has("algorithmRef")).isFalse();
        } else {
            assertThat(properties.required("algorithmRef")).isEqualTo(ref(report, algorithm));
            expected.add(link("algorithm", algorithm));
        }
        assertDependencies(
                report, name, expected.stream().map(link -> ref(report, link.name())).toList());
        if (expected.isEmpty() || report.required("specVersion").asText().equals("1.6")) {
            assertThat(properties.has("relatedCryptographicAssets")).isFalse();
        } else {
            assertThat(properties.required("relatedCryptographicAssets").elements())
                    .toIterable()
                    .containsExactlyInAnyOrderElementsOf(
                            expected.stream()
                                    .map(link ->
                                            json.createObjectNode()
                                                    .put("type", link.type())
                                                    .put("ref", ref(report, link.name()).asText()))
                                    .toList());
        }
    }

    private void assertDependencies(JsonNode report, String name, List<JsonNode> targets) {
        JsonNode source = ref(report, name);
        List<JsonNode> dependencies =
                StreamSupport.stream(report.path("dependencies").spliterator(), false)
                        .filter(dep -> dep.required("ref").equals(source))
                        .toList();
        if (targets.isEmpty()) {
            assertThat(dependencies).isEmpty();
        } else {
            assertThat(dependencies).hasSize(1);
            assertThat(dependencies.getFirst().required("dependsOn").elements())
                    .toIterable()
                    .containsExactlyInAnyOrderElementsOf(targets);
        }
    }
}
