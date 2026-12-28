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
import com.github.packageurl.PackageURL;
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.VersionRange;
import com.ibm.mapper.mapper.asn1.Asn1SignatureMapper;
import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaSignatureMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CertificateExtensions;
import com.ibm.mapper.model.CertificateExtensions.BasicConstraints;
import com.ibm.mapper.model.CertificateExtensions.KeyUsage;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.Sha256Fingerprint;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.io.InputStream;
import java.math.BigInteger;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

class CertificateTest {
    private static final String SUBJECT_KEY_SHA256 =
            "93e597ef593e31bccd30b2cb5a106f4455f9b7574fc4512f5b104a935a0a00a9";
    private final ObjectMapper json = new ObjectMapper();
    @TempDir Path tempDir;

    @ParameterizedTest
    @CsvSource({
        "DH, FFDH, key-agree, 1.2.840.113549.1.3.1",
        "DiffieHellman, FFDH, key-agree, 1.2.840.113549.1.3.1",
        "1.2.840.10046.2.1, FFDH, key-agree, 1.2.840.10046.2.1",
        "1.2.840.113549.1.3.1, FFDH, key-agree, 1.2.840.113549.1.3.1",
        "1.3.132.1.12, ECDH, key-agree, 1.3.132.1.12",
        "1.2.840.10040.4.1, DSA, signature, 1.2.840.10040.4.1",
        "1.2.840.113549.1.1.10, RSA-PSS, signature, 1.2.840.113549.1.1.10",
        "2.5.8.1.1, RSA, pke, 2.5.8.1.1"
    })
    void resolvesTheSubjectKeyAndRsaPssIssuerFromJcaMappings(
            String input, String name, String primitive, String oid) throws Exception {
        DetectionLocation location = new DetectionLocation("cert.pem", 1);
        Algorithm subject =
                (Algorithm) new JcaAlgorithmMapper().parse(input, location).orElseThrow();
        PublicKey subjectKey = new PublicKey(location, "DER", subject);
        Algorithm issuer =
                (Algorithm) new JcaSignatureMapper().parse("RSASSA-PSS", location).orElseThrow();
        Certificate certificate =
                new Certificate(location, null, null, null, null, null, "PEM", subjectKey, issuer);
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(certificate.deepCopy()));

        JsonNode report = document(output);
        JsonNode properties = certificateProperties(report);
        JsonNode signature = resolve(report, properties.required("signatureAlgorithmRef").asText());
        assertThat(signature.required("name").asText()).isEqualTo("RSA-PSS");
        assertThat(signature.at("/cryptoProperties/algorithmProperties/primitive").asText())
                .isEqualTo("signature");
        assertThat(signature.at("/cryptoProperties/oid").asText())
                .isEqualTo("1.2.840.113549.1.1.10");

        JsonNode key = resolve(report, properties.required("subjectPublicKeyRef").asText());
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        JsonNode algorithm = resolve(report, material.required("algorithmRef").asText());
        assertThat(algorithm.required("name").asText()).isEqualTo(name);
        assertThat(algorithm.at("/cryptoProperties/algorithmProperties/primitive").asText())
                .isEqualTo(primitive);
        assertThat(algorithm.at("/cryptoProperties/oid").asText()).isEqualTo(oid);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void distinguishesRsaIssuerSignaturesByKeyLength(Version version) throws Exception {
        Certificate small = signedCertificate("small.pem", "SHA256withRSA", 2048);
        Certificate large = signedCertificate("large.pem", "SHA256withRSA", 4096);
        Certificate pss = signedCertificate("pss.pem", "RSASSA-PSS", 3072);
        Certificate unknown = signedCertificate("unknown.pem", "SHA256withRSA", null);
        Certificate other = signedCertificate("other.pem", "SHA256withRSA", null);
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(small, large, pss, unknown, other));

        JsonNode report = document(output);
        assertIssuerSignature(report, small, "RSA-PKCS1-1.5-SHA-256-2048", "2048", "RSASSA-PKCS1");
        assertIssuerSignature(report, large, "RSA-PKCS1-1.5-SHA-256-4096", "4096", "RSASSA-PKCS1");
        assertIssuerSignature(report, pss, "RSA-PSS-3072", "3072", "RSASSA-PSS");

        JsonNode merged = issuerSignature(report, unknown);
        assertThat(issuerSignature(report, other)).isEqualTo(merged);
        assertThat(merged.required("name").asText()).isEqualTo("RSA-PKCS1-1.5-SHA-256");
        assertThat(merged.at("/cryptoProperties/algorithmProperties").has("parameterSetIdentifier"))
                .isFalse();
    }

    private Certificate signedCertificate(String file, String algorithm, Integer bits) {
        DetectionLocation location = new DetectionLocation(file);
        Algorithm signature =
                (Algorithm) new JcaSignatureMapper().parse(algorithm, location).orElseThrow();
        if (bits != null) {
            signature.put(new KeyLength(bits, location));
        }
        return new Certificate(location, null, null, null, null, null, "PEM", null, signature);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void distinguishesPssIssuerSignaturesByDeclaredHash(Version version) throws Exception {
        // Both certificates have the same signature OID and issuer key size.
        Certificate first = pssCertificate("first.pem", "2.16.840.1.101.3.4.2.1");
        Certificate second = pssCertificate("second.pem", "2.16.840.1.101.3.4.2.3");
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(first.deepCopy(), second.deepCopy()));

        // Follow the references in a schema-validated report, including each hash dependency.
        JsonNode report = document(output);
        assertPssSignature(report, first, "SHA-256");
        assertPssSignature(report, second, "SHA-512");
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void distinguishesPssIssuerSignaturesByMaskAndSaltLength(Version version) throws Exception {
        // Keep the signing hash and key size fixed across all three certificates.
        String sha256 = "2.16.840.1.101.3.4.2.1";
        String mgf1 = "1.2.840.113549.1.1.8";
        Certificate unknownMask = pssCertificate("unknown.pem", sha256, null, 160);
        Certificate first = pssCertificate("first.pem", sha256, mgf1, 160);
        Certificate second = pssCertificate("second.pem", sha256, mgf1, 256);

        // Each certificate must still resolve to its own variant after copying and merging.
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(
                                List.of(
                                        unknownMask.deepCopy(),
                                        first.deepCopy(),
                                        second.deepCopy()));
        JsonNode report = document(output);
        assertIssuerSignature(
                report, unknownMask, "RSA-PSS-SHA-256-160-3072", "3072", "RSASSA-PSS");
        assertIssuerSignature(report, first, "RSA-PSS-SHA-256-MGF1-160-3072", "3072", "RSASSA-PSS");
        assertIssuerSignature(
                report, second, "RSA-PSS-SHA-256-MGF1-256-3072", "3072", "RSASSA-PSS");
    }

    private Certificate pssCertificate(String file, String hashOid) {
        return pssCertificate(file, hashOid, null, null);
    }

    private Certificate pssCertificate(
            String file, String hashOid, String maskOid, Integer saltBits) {
        // Decode the mask independently of the signing hash.
        DetectionLocation location = new DetectionLocation(file);
        Asn1SignatureMapper mapper = new Asn1SignatureMapper();
        Algorithm signature =
                mapper.map("1.2.840.113549.1.1.10", hashOid, location).node().orElseThrow();
        mapper.mapMaskGenAlgorithm(maskOid, null, location).node().ifPresent(signature::put);

        // Add the decoded salt size and known issuer key size in bits.
        if (saltBits != null) {
            signature.put(new SaltLength(saltBits, location));
        }
        signature.put(new KeyLength(3072, location));
        return Certificate.builder(location).signatureAlgorithm(signature).build();
    }

    private void assertPssSignature(JsonNode report, Certificate certificate, String digest) {
        // The hash distinguishes schemes within the same family and OID.
        JsonNode signature =
                assertIssuerSignature(
                        report, certificate, "RSA-PSS-" + digest + "-3072", "3072", "RSASSA-PSS");
        assertThat(signature.at("/cryptoProperties/oid").asText())
                .isEqualTo("1.2.840.113549.1.1.10");

        // Each scheme must depend on its own hash alone.
        JsonNode hash =
                components(report)
                        .filter(component -> digest.equals(component.required("name").asText()))
                        .findFirst()
                        .orElseThrow();
        assertDependencies(report, signature, hash);
    }

    private JsonNode issuerSignature(JsonNode report, Certificate certificate) {
        JsonNode emitted = resolve(report, certificate.getUuid().toString());
        JsonNode properties = emitted.at("/cryptoProperties/certificateProperties");
        return resolve(report, properties.required("signatureAlgorithmRef").asText());
    }

    private JsonNode assertIssuerSignature(
            JsonNode report, Certificate certificate, String name, String bits, String family) {
        JsonNode signature = issuerSignature(report, certificate);
        assertThat(signature.required("name").asText()).isEqualTo(name);
        JsonNode properties = signature.at("/cryptoProperties/algorithmProperties");
        assertThat(properties.required("parameterSetIdentifier").asText()).isEqualTo(bits);
        if (report.required("specVersion").asText().equals("1.7")) {
            assertThat(properties.required("algorithmFamily").asText()).isEqualTo(family);
        }
        return signature;
    }

    @Test
    void mergesCertificateAndSubjectKeyOccurrencesByFingerprint() throws Exception {
        String fingerprint = "ab".repeat(32);
        String bundlePath = tempDir.resolve("ca-certificates.crt").toString();
        Certificate bundled =
                certificate(new DetectionLocation(bundlePath, 42, 0, List.of(), null), fingerprint);
        Certificate individual = certificate(new DetectionLocation("ca.pem"), fingerprint);
        // The same bundle occurrence can also arrive relative to the project root.
        Certificate partial =
                certificate(new DetectionLocation("ca-certificates.crt", 42, 0), fingerprint);
        partial.getChildren().clear();
        PackageURL subject = new PackageURL("pkg:generic/web-server@1.0.0");
        CBOMOptions options =
                CBOMOptions.builder().projectDirectory(tempDir).subject(subject).build();
        CBOMOutputFile output =
                new CBOMOutputFileFactory(options).createOutputFormat(List.of(bundled));
        output.add(List.of(individual.deepCopy(), partial));

        JsonNode report = document(output);
        JsonNode application = report.at("/metadata/component");
        assertThat(application.required("purl").asText()).isEqualTo(subject.canonicalize());
        assertThat(report.at("/compositions/0/assemblies/0"))
                .isEqualTo(application.required("bom-ref"));
        assertThat(components(report)).hasSize(4);
        JsonNode emitted = resolve(report, bundled.getUuid().toString());
        assertThat(emitted.required("name").asText()).contains(fingerprint);
        JsonNode properties = emitted.at("/cryptoProperties/certificateProperties");
        assertThat(properties.required("certificateFormat").asText()).isEqualTo("PEM");
        JsonNode key = resolve(report, properties.required("subjectPublicKeyRef").asText());
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertThat(material.required("type").asText()).isEqualTo("public-key");
        JsonNode keyAlgorithm = resolve(report, material.required("algorithmRef").asText());
        assertThat(keyAlgorithm.required("name").asText()).isEqualTo("ECDSA");
        JsonNode signature = resolve(report, properties.required("signatureAlgorithmRef").asText());
        assertThat(signature.required("name").asText()).isEqualTo("RSA-PKCS1-1.5");
        assertThat(report.required("dependencies").size()).isEqualTo(2);
        assertDependencies(report, emitted, key, signature);
        assertDependencies(report, key, keyAlgorithm);

        JsonNode bundle =
                json.createObjectNode()
                        .put("location", "ca-certificates.crt")
                        .put("line", 42)
                        .put("offset", 0);
        JsonNode file = json.createObjectNode().put("location", "ca.pem");
        for (JsonNode component : List.of(emitted, key, keyAlgorithm, signature)) {
            assertThat(component.at("/evidence/occurrences").elements())
                    .toIterable()
                    .containsExactlyInAnyOrder(bundle, file);
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void distinctCertificatesShareOneIdentifiedSubjectKey(Version version) throws Exception {
        // Each certificate has its own identity and a freshly decoded copy of the same key.
        byte[] spki =
                readCertificate("certificates/ec-subject-rsa-issuer.der")
                        .getPublicKey()
                        .getEncoded();
        Certificate first = certificate(new DetectionLocation("original.crt"), "original");
        Certificate second = certificate(new DetectionLocation("renewed.crt"), "renewed");
        Certificate duplicate = certificate(new DetectionLocation("bundle.pem"), "renewed");
        for (Certificate certificate : List.of(first, second, duplicate)) {
            DetectionLocation location = certificate.getDetectionContext();
            certificate.put(
                    new PublicKey(location, "DER", new ECDSA(location), spki, SUBJECT_KEY_SHA256));
        }

        // A standalone key and a repeated certificate must still use the retained reference.
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(first, second.deepCopy()));
        output.getBom();
        DetectionLocation standalone = new DetectionLocation("public.pem");
        output.add(
                List.of(
                        duplicate,
                        new PublicKey(standalone, "DER", null, spki, SUBJECT_KEY_SHA256)));

        // Check the two certificates, one key and two algorithms, including all dependency edges.
        JsonNode report = document(output);
        assertThat(components(report)).hasSize(5);
        assertThat(report.required("dependencies").size()).isEqualTo(3);
        String keyRef = first.getSubjectPublicKey().orElseThrow().getUuid().toString();
        assertThat(report.findValuesAsText("subjectPublicKeyRef")).containsExactly(keyRef, keyRef);
        assertCertificateLinks(report, first);
        assertCertificateLinks(report, second);

        // Key metadata and links survive independent of the certificate's issuer signature.
        JsonNode key = resolve(report, keyRef);
        assertThat(key.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactly("original.crt", "renewed.crt", "bundle.pem", "public.pem");
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertThat(material.required("type").asText()).isEqualTo("public-key");
        assertThat(material.required("format").asText()).isEqualTo("DER");
        assertThat(Base64.getDecoder().decode(material.required("value").asText()))
                .containsExactly(spki);
        JsonNode algorithm = resolve(report, material.required("algorithmRef").asText());
        assertThat(algorithm.required("name").asText()).isEqualTo("ECDSA");
        assertDependencies(report, key, algorithm);
        if (version == Version.VERSION_17) {
            assertThat(material.required("fingerprint")).isEqualTo(fingerprint(SUBJECT_KEY_SHA256));
            assertThat(material.required("relatedCryptographicAssets").elements())
                    .toIterable()
                    .containsExactly(
                            json.createObjectNode()
                                    .put("type", "algorithm")
                                    .put("ref", algorithm.required("bom-ref").asText()));
        } else {
            assertThat(material.has("fingerprint")).isFalse();
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void labelsKeyStoreEntriesWithoutLosingTheLibraryRange(Version version) throws Exception {
        // Label an entry after the scanner has recorded its position and library range.
        LibraryRange range = new LibraryRange("bcprov", VersionRange.of("1.84", ""));
        DetectionLocation location =
                new DetectionLocation("lib/security/cacerts", 3, 9)
                        .withLibraryRange(range)
                        .withAdditionalContext("JKS trustedCertEntry: root");
        Certificate stored = certificate(location, "ca");
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(stored));

        // The label belongs to the occurrence and the range belongs to the component.
        JsonNode emitted = resolve(document(output), stored.getUuid().toString());
        assertThat(emitted.at("/evidence/occurrences"))
                .isEqualTo(
                        json.readTree(
                                """
                                [{"location":"lib/security/cacerts","line":3,"offset":9,
                                  "additionalContext":"JKS trustedCertEntry: root"}]
                                """));
        assertThat(emitted.required("properties"))
                .isEqualTo(
                        json.readTree(
                                """
                                [{"name":"cbomkit:library","value":"bcprov@[1.84,)"}]
                                """));
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void mergesComponentPropertiesIndependentlyOfOccurrenceContext(Version version)
            throws Exception {
        String entry = "trustedCertEntry: globalsignr4";
        Certificate stored =
                certificate(
                        new DetectionLocation(
                                "lib/security/cacerts", null, null, List.of(entry), null),
                        "ca");
        stored.addProperty("cbomkit:rootPrograms", "Mozilla");
        stored.addProperty("cbomkit:rootPrograms", "Microsoft");
        Certificate pem = certificate(new DetectionLocation("ca.pem"), "ca");
        pem.addProperty("cbomkit:rootPrograms", "Microsoft");
        pem.addProperty("cbomkit:rootPrograms", "Apple");
        pem.getSubjectPublicKey().orElseThrow().addProperty("example:key:source", "reference");

        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(stored));
        output.add(List.of(pem.deepCopy()));
        JsonNode report = document(output);
        assertThat(report.findValues("certificateProperties")).hasSize(1);
        JsonNode certificate = resolve(report, stored.getUuid().toString());
        assertThat(certificate.required("properties"))
                .isEqualTo(
                        json.readTree(
                                """
                                [
                                  {"name": "cbomkit:rootPrograms", "value": "Mozilla"},
                                  {"name": "cbomkit:rootPrograms", "value": "Microsoft"},
                                  {"name": "cbomkit:rootPrograms", "value": "Apple"}
                                ]
                                """));
        assertThat(certificate.at("/evidence/occurrences").elements())
                .toIterable()
                .containsExactly(
                        json.createObjectNode()
                                .put("location", "lib/security/cacerts")
                                .put("additionalContext", entry),
                        json.createObjectNode().put("location", "ca.pem"));

        JsonNode key =
                resolve(
                        report,
                        certificateProperties(report).required("subjectPublicKeyRef").asText());
        assertThat(key.required("properties"))
                .isEqualTo(
                        json.readTree(
                                """
                                [{"name": "example:key:source", "value": "reference"}]
                                """));
        assertThat(report.findValues("properties")).hasSize(2);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void linksOnlyReportedIssuersByIdentityAcrossReadsAndFiles(Version version) throws Exception {
        DetectionLocation bundle = new DetectionLocation("bundle.pem");
        Certificate bundledIssuer = certificate(bundle, "issuerA");
        Certificate issuerA = certificate(new DetectionLocation("a.pem"), "issuerA");
        Certificate issuerB = certificate(new DetectionLocation("b.pem"), "issuerB");
        Certificate leaf = certificate(new DetectionLocation("leaf.pem"), "leaf");
        leaf.addIssuer(issuerA);
        leaf.addIssuer(issuerB);
        leaf.addIssuer(certificate(bundle, "missing"));

        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(bundledIssuer, leaf.deepCopy()));
        JsonNode initial = document(output);
        assertThat(initial.findValues("certificateProperties")).hasSize(2);
        assertCertificateLinks(initial, leaf, bundledIssuer);

        // A second occurrence repeats one link. The other issuer arrives under a protocol.
        Certificate bundledLeaf = certificate(bundle, "leaf");
        bundledLeaf.addIssuer(bundledIssuer);
        TLS tls = new TLS(bundle);
        tls.put(issuerB);
        output.add(List.of(bundledLeaf, issuerA, tls));
        output.getBom();
        JsonNode report = document(output);
        assertThat(report.findValues("certificateProperties")).hasSize(3);
        assertThat(
                        resolve(report, bundledIssuer.getUuid().toString())
                                .at("/evidence/occurrences")
                                .findValuesAsText("location"))
                .containsExactlyInAnyOrder("bundle.pem", "a.pem");
        assertCertificateLinks(report, leaf, bundledIssuer, issuerB);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void retainsSelfSignedAndMutualIssuerLinksThroughCopies(Version version) throws Exception {
        DetectionLocation bundle = new DetectionLocation("bundle.pem");
        Certificate root = certificate(bundle, null);
        Certificate first = certificate(bundle, "first");
        Certificate second = certificate(bundle, "second");
        root.addIssuer(root);
        first.addIssuer(second);
        second.addIssuer(first);

        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(
                                List.of(root.deepCopy(), first.deepCopy(), second.deepCopy()));
        JsonNode report = document(output);
        assertCertificateLinks(report, root, root);
        assertCertificateLinks(report, first, second);
        assertCertificateLinks(report, second, first);
    }

    @ParameterizedTest
    @CsvSource({"PEM, DER", "DER, PEM", "PEM,", ", PEM"})
    void omitsTheFormatWhenCertificateOccurrencesDisagree(String first, String second)
            throws Exception {
        String fingerprint = "ab".repeat(32);
        Certificate original = certificate(new DetectionLocation("one.crt"), fingerprint, first);
        Certificate other = certificate(new DetectionLocation("two.crt"), fingerprint, second);
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(original, other));

        JsonNode report = document(output);
        assertThat(report.findValues("certificateProperties")).hasSize(1);
        JsonNode emitted = resolve(report, original.getUuid().toString());
        assertThat(emitted.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactlyInAnyOrder("one.crt", "two.crt");
        JsonNode properties = certificateProperties(report);
        assertThat(properties.has("certificateFormat")).isFalse();

        // Another copy in the first format cannot restore it or change either reference.
        output.add(List.of(certificate(new DetectionLocation("three.crt"), fingerprint, first)));
        assertThat(certificateProperties(document(output))).isEqualTo(properties);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void emitsDecodedCertificateAndKeyFieldsOnlyIn17(Version version) throws Exception {
        var extensions =
                CertificateExtensions.builder()
                        .basicConstraints(new BasicConstraints(true, 0))
                        .keyUsage(Set.of(KeyUsage.CRL_SIGN, KeyUsage.KEY_CERT_SIGN))
                        .extendedKeyUsage(List.of("serverAuth", "clientAuth"))
                        .subjectAlternativeNames(List.of("DNS:example.org", "IP:192.0.2.1"))
                        .subjectKeyIdentifier("00a1")
                        .authorityKeyIdentifier("ff22")
                        .addExtension("certificatePolicies", "1.2.3.4")
                        .addExtension("authorityInformationAccess", null)
                        .addExtension("1.2.3.5", "internal")
                        .addExtension("vendorFlag", null)
                        .build();
        DetectionLocation location = new DetectionLocation("ca.crt");
        byte[] subjectKeyInfo =
                readCertificate("certificates/ec-subject-rsa-issuer.der")
                        .getPublicKey()
                        .getEncoded();
        PublicKey key = new PublicKey(location, "DER", null, subjectKeyInfo);
        Certificate ca =
                Certificate.builder(location)
                        .identity("whole-certificate-id")
                        .serialNumber(new BigInteger("80AB", 16))
                        .fingerprint(new Sha256Fingerprint("ab".repeat(32)))
                        .notValidBefore(Instant.EPOCH)
                        .notValidAfter(Instant.parse("2030-01-01T00:00:00Z"))
                        .certificateFormat("PEM")
                        .certificateFileExtension("crt")
                        .subjectPublicKey(key)
                        .extensions(extensions)
                        .build();
        CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(ca, ca.deepCopy()));
        JsonNode report = document(output);
        JsonNode properties = certificateProperties(report);
        JsonNode material =
                resolve(report, properties.required("subjectPublicKeyRef").asText())
                        .at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertThat(properties.has("certificateExtension")).isFalse();
        for (String field :
                List.of(
                        "certificateState",
                        "creationDate",
                        "activationDate",
                        "deactivationDate",
                        "revocationDate",
                        "destructionDate")) {
            assertThat(properties.has(field)).as(field).isFalse();
        }
        if (version == Version.VERSION_16) {
            for (String field :
                    List.of(
                            "serialNumber",
                            "fingerprint",
                            "certificateFileExtension",
                            "certificateExtensions")) {
                assertThat(properties.has(field)).as(field).isFalse();
            }
            assertThat(material.has("fingerprint")).isFalse();
            return;
        }
        assertThat(properties.required("serialNumber").asText()).isEqualTo("80AB");
        assertThat(properties.required("certificateFileExtension").asText()).isEqualTo("crt");
        assertThat(properties.required("certificateFormat").asText()).isEqualTo("PEM");
        assertThat(properties.required("fingerprint")).isEqualTo(fingerprint("ab".repeat(32)));
        assertThat(material.required("fingerprint")).isEqualTo(fingerprint(SUBJECT_KEY_SHA256));
        // A name alone is sufficient for vendorFlag, but not for authorityInformationAccess.
        assertThat(properties.required("certificateExtensions"))
                .isEqualTo(
                        json.readTree(
                                """
                                [
                                  {"commonExtensionName":"basicConstraints","commonExtensionValue":"CA:TRUE, pathlen:0"},
                                  {"commonExtensionName":"keyUsage","commonExtensionValue":"keyCertSign, cRLSign"},
                                  {"commonExtensionName":"extendedKeyUsage","commonExtensionValue":"serverAuth, clientAuth"},
                                  {"commonExtensionName":"subjectAlternativeName","commonExtensionValue":"DNS:example.org, IP:192.0.2.1"},
                                  {"commonExtensionName":"subjectKeyIdentifier","commonExtensionValue":"00A1"},
                                  {"commonExtensionName":"authorityKeyIdentifier","commonExtensionValue":"FF22"},
                                  {"commonExtensionName":"certificatePolicies","commonExtensionValue":"1.2.3.4"},
                                  {"customExtensionName":"1.2.3.5","customExtensionValue":"internal"},
                                  {"customExtensionName":"vendorFlag"}
                                ]
                                """));

        // The same certificate in a container has no certificate file extension. A later
        // file occurrence cannot restore it, and the decoded fields still apply.
        output.add(
                List.of(
                        certificate(new DetectionLocation("truststore"), "whole-certificate-id"),
                        ca));
        JsonNode merged = certificateProperties(document(output));
        assertThat(merged.has("certificateFileExtension")).isFalse();
        assertThat(merged.required("certificateExtensions"))
                .isEqualTo(properties.required("certificateExtensions"));
        assertThat(merged.required("fingerprint")).isEqualTo(properties.required("fingerprint"));
    }

    @Test
    void mergesPartialDetectionsWithoutGuessingAFileExtensionOrFingerprint() throws Exception {
        String identity = "ab".repeat(32);
        var partial = certificate(new DetectionLocation("manifest.yaml"), identity);
        var leaf =
                Certificate.builder(new DetectionLocation("leaf.pem"))
                        .identity(identity)
                        .certificateFormat("PEM")
                        .certificateFileExtension("pem")
                        .extensions(
                                CertificateExtensions.builder()
                                        .basicConstraints(new BasicConstraints(false, null))
                                        .build())
                        .build();
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(partial));
        JsonNode first = certificateProperties(document(output));
        assertThat(first.has("certificateExtensions")).isFalse();
        assertThat(first.has("certificateFileExtension")).isFalse();

        output.add(List.of(leaf, leaf.deepCopy()));
        JsonNode report = document(output);
        JsonNode properties = certificateProperties(report);
        assertThat(properties.has("certificateFileExtension")).isFalse();
        assertThat(properties.has("serialNumber")).isFalse();
        assertThat(report.findValues("fingerprint")).isEmpty();
        assertThat(properties.required("certificateExtensions"))
                .isEqualTo(
                        json.readTree(
                                """
                                [{"commonExtensionName":"basicConstraints","commonExtensionValue":"CA:FALSE"}]
                                """));
    }

    private JsonNode fingerprint(String content) {
        return json.createObjectNode().put("alg", "SHA-256").put("content", content);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void dropsOnlyConflictingCertificateFactsAcrossOccurrences(boolean reverse) throws Exception {
        Certificate a =
                Certificate.builder(new DetectionLocation("a.pem"))
                        .identity("shared")
                        .serialNumber(BigInteger.ONE)
                        .fingerprint(new Sha256Fingerprint("ab".repeat(32)))
                        .extensions(
                                CertificateExtensions.builder()
                                        .basicConstraints(new BasicConstraints(false, null))
                                        .keyUsage(Set.of(KeyUsage.DIGITAL_SIGNATURE))
                                        .extendedKeyUsage(List.of("clientAuth"))
                                        .addExtension("1.2.3.4", "first")
                                        .addExtension("vendorFlag", null)
                                        .build())
                        .build();
        Certificate b =
                Certificate.builder(new DetectionLocation("b.pem"))
                        .identity("shared")
                        .serialNumber(BigInteger.TWO)
                        .fingerprint(new Sha256Fingerprint("cd".repeat(32)))
                        .extensions(
                                CertificateExtensions.builder()
                                        .basicConstraints(new BasicConstraints(false, null))
                                        .keyUsage(
                                                Set.of(
                                                        KeyUsage.DIGITAL_SIGNATURE,
                                                        KeyUsage.KEY_ENCIPHERMENT))
                                        .subjectAlternativeNames(List.of("DNS:example.org"))
                                        .addExtension("1.2.3.4", "second")
                                        .addExtension("vendorFlag", "enabled")
                                        .build())
                        .build();
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(reverse ? List.of(b, a) : List.of(a, b));

        JsonNode properties = certificateProperties(document(output));
        assertThat(properties.has("serialNumber")).isFalse();
        assertThat(properties.has("fingerprint")).isFalse();
        assertThat(properties.required("certificateExtensions").elements())
                .toIterable()
                .containsExactlyInAnyOrder(
                        json.createObjectNode()
                                .put("commonExtensionName", "basicConstraints")
                                .put("commonExtensionValue", "CA:FALSE"),
                        json.createObjectNode()
                                .put("commonExtensionName", "extendedKeyUsage")
                                .put("commonExtensionValue", "clientAuth"),
                        json.createObjectNode()
                                .put("commonExtensionName", "subjectAlternativeName")
                                .put("commonExtensionValue", "DNS:example.org"),
                        json.createObjectNode()
                                .put("customExtensionName", "vendorFlag")
                                .put("customExtensionValue", "enabled"));

        // A later matching observation cannot settle an earlier disagreement.
        output.add(List.of(a.deepCopy()));
        assertThat(certificateProperties(document(output))).isEqualTo(properties);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void laterSubjectKeyIdentityResolvesRegardlessOfStandaloneKeyOrder(boolean standaloneFirst)
            throws Exception {
        // The certificate may initially lack the key identity already known from another file.
        DetectionLocation original =
                new DetectionLocation("partial.pem")
                        .withLibraryRange(new LibraryRange("bcprov", VersionRange.of("1.84", "")));
        Certificate partial = certificate(original, "same");
        PublicKey subject = partial.getSubjectPublicKey().orElseThrow();
        TLS tls = new TLS(original);
        tls.put(subject.deepCopy());
        PublicKey standalone =
                new PublicKey(new DetectionLocation("key.der"), "DER", null, null, "shared");
        CBOMOutputFile output = new CBOMOutputFile();
        if (standaloneFirst) {
            output.add(List.of(standalone));
        }
        output.add(List.of(partial, tls));
        output.getBom();

        // Only the partial detection supplied the key algorithm.
        DetectionLocation location = new DetectionLocation("full.pem");
        Certificate full = certificate(location, "same");
        full.put(new PublicKey(location, "DER", null, null, "shared"));
        output.add(List.of(full, standalone));

        // The retained component has every occurrence and both sides of the dependency graph.
        JsonNode report = document(output);
        assertThat(report.findValues("relatedCryptoMaterialProperties")).hasSize(1);
        assertThat(report.required("dependencies").size()).isEqualTo(3);
        assertCertificateLinks(report, partial);
        PublicKey first = standaloneFirst ? standalone : subject;
        JsonNode key = resolve(report, first.getUuid().toString());
        assertThat(key.required("name").asText()).isEqualTo("public-key@id:shared");
        assertThat(key.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactlyInAnyOrder("partial.pem", "full.pem", "key.der");
        assertThat(key.required("properties").findValuesAsText("value"))
                .containsExactlyInAnyOrder("bcprov@[1.84,)", "*");
        JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertDependencies(
                report, key, resolve(report, material.required("algorithmRef").asText()));

        // The protocol also referenced the original key before the identity was known.
        JsonNode protocol = report.findValue("protocolProperties");
        assertThat(protocol.required("cryptoRefArray"))
                .isEqualTo(json.createArrayNode().add(key.required("bom-ref")));
        assertThat(protocol.at("/relatedCryptographicAssets/0/ref"))
                .isEqualTo(key.required("bom-ref"));
    }

    @Test
    void laterOccurrenceCanSupplyMissingCertificateAndSubjectKeyFingerprints() throws Exception {
        var partial = certificate(new DetectionLocation("partial.pem"), "shared");
        var decoded = readCertificate("certificates/ec-subject-rsa-issuer.der");
        var location = new DetectionLocation("full.pem");
        var tbsFingerprint = Sha256Fingerprint.of(decoded.getTBSCertificate());
        var full =
                Certificate.builder(location)
                        .identity("shared")
                        .serialNumber(decoded.getSerialNumber())
                        .fingerprint(tbsFingerprint)
                        .certificateFormat("PEM")
                        .subjectPublicKey(
                                new PublicKey(
                                        location, "DER", null, decoded.getPublicKey().getEncoded()))
                        .build();
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(partial));
        JsonNode initial = document(output);
        assertThat(initial.findValues("fingerprint")).isEmpty();
        String keyRef = certificateProperties(initial).required("subjectPublicKeyRef").asText();

        output.add(List.of(full));
        JsonNode report = document(output);
        JsonNode properties = certificateProperties(report);
        assertThat(properties.required("subjectPublicKeyRef").asText()).isEqualTo(keyRef);
        assertThat(properties.required("serialNumber").asText()).isEqualTo("0285");
        assertThat(properties.required("fingerprint")).isEqualTo(fingerprint(tbsFingerprint.hex()));
        assertThat(
                        resolve(report, keyRef)
                                .at(
                                        "/cryptoProperties/relatedCryptoMaterialProperties/fingerprint"))
                .isEqualTo(fingerprint(SUBJECT_KEY_SHA256));
    }

    @Test
    void matchingMetadataDoesNotMergeDifferentOrMissingIdentities() throws Exception {
        DetectionLocation location = new DetectionLocation("bundle.pem");
        Certificate first = certificate(location, "ab".repeat(32));
        Certificate second = certificate(location, "cd".repeat(32));
        Certificate unidentified = certificate(location, null);
        Certificate blank = certificate(location, " ");
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(first, second, unidentified, blank));

        JsonNode report = document(output);
        for (Certificate input : List.of(first, second, unidentified, blank)) {
            JsonNode emitted = resolve(report, input.getUuid().toString());
            JsonNode properties = emitted.at("/cryptoProperties/certificateProperties");
            JsonNode key = resolve(report, properties.required("subjectPublicKeyRef").asText());
            assertThat(key.required("bom-ref").asText())
                    .isEqualTo(input.getSubjectPublicKey().orElseThrow().getUuid().toString());
        }
        for (Certificate input : List.of(unidentified, blank)) {
            assertThat(resolve(report, input.getUuid().toString()).required("name").asText())
                    .isEqualTo("certificate@" + input.getUuid());
        }
    }

    private Certificate certificate(DetectionLocation location, String identity) {
        return certificate(location, identity, "PEM");
    }

    private Certificate certificate(DetectionLocation location, String identity, String format) {
        return new Certificate(
                location,
                identity,
                "CN=Subject",
                "CN=Issuer",
                Instant.parse("2026-01-01T00:00:00Z"),
                Instant.parse("2027-01-01T00:00:00Z"),
                format,
                new PublicKey(location, "DER", new ECDSA(location)),
                new RSA(Signature.class, location));
    }

    private X509Certificate readCertificate(String path) throws Exception {
        try (InputStream input = Files.newInputStream(Path.of("src/test/files", path))) {
            return (X509Certificate)
                    CertificateFactory.getInstance("X.509").generateCertificate(input);
        }
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void preservesPemAndDerMetadataAndResolvesBothRoles(boolean emitLinkedAssetsFirst)
            throws Exception {
        // Both public fixtures contain the same EC subject certificate, signed by an RSA issuer.
        List<JsonNode> reports = new ArrayList<>();
        for (String format : List.of("PEM", "DER")) {
            String path =
                    "certificates/ec-subject-rsa-issuer."
                            + format.toLowerCase(java.util.Locale.ROOT);
            X509Certificate decoded = readCertificate(path);
            assertThat(decoded.getPublicKey().getAlgorithm()).isEqualTo("EC");
            assertThat(decoded.getSigAlgOID()).isEqualTo("1.2.840.113549.1.1.11");
            DetectionLocation location =
                    format.equals("DER")
                            ? new DetectionLocation(path)
                            : new DetectionLocation(path, 1, 0);
            PublicKey subjectKey =
                    new PublicKey(
                            location,
                            "DER",
                            new ECDSA(new Secp256r1(location), location),
                            decoded.getPublicKey().getEncoded());
            RSA issuerSignature = new RSA(Signature.class, location);
            issuerSignature.put(new SHA2(256, location));
            issuerSignature.put(new Oid(decoded.getSigAlgOID(), location));
            Certificate certificate =
                    Certificate.builder(location)
                            .subjectName(decoded.getSubjectX500Principal().getName())
                            .issuerName(decoded.getIssuerX500Principal().getName())
                            .serialNumber(decoded.getSerialNumber())
                            .notValidBefore(decoded.getNotBefore().toInstant())
                            .notValidAfter(decoded.getNotAfter().toInstant())
                            .fingerprint(Sha256Fingerprint.of(decoded.getTBSCertificate()))
                            .certificateFormat(format)
                            .subjectPublicKey(subjectKey)
                            .signatureAlgorithm(issuerSignature)
                            .build();

            // Separate add calls exercise both insertion orders and canonical algorithm merging.
            CBOMOutputFile output = new CBOMOutputFile();
            if (emitLinkedAssetsFirst) {
                output.add(List.of(subjectKey.deepCopy(), issuerSignature.deepCopy()));
            }
            output.add(List.of(certificate.deepCopy()));
            output.add(List.of(certificate.deepCopy()));
            if (!emitLinkedAssetsFirst) {
                output.add(List.of(subjectKey.deepCopy(), issuerSignature.deepCopy()));
            }
            JsonNode report = document(output);
            reports.add(report);
            JsonNode emitted =
                    components(report)
                            .filter(component ->
                                    "certificate"
                                            .equals(
                                                    component
                                                            .at("/cryptoProperties/assetType")
                                                            .asText()))
                            .findFirst()
                            .orElseThrow();
            JsonNode properties = emitted.at("/cryptoProperties/certificateProperties");
            assertThat(emitted.required("type").asText()).isEqualTo("cryptographic-asset");
            assertThat(emitted.required("bom-ref").asText())
                    .isEqualTo(certificate.getUuid().toString());
            assertThat(properties.required("subjectName").asText())
                    .isEqualTo(decoded.getSubjectX500Principal().getName());
            assertThat(properties.required("issuerName").asText())
                    .isEqualTo(decoded.getIssuerX500Principal().getName());
            assertThat(properties.required("notValidBefore").asText())
                    .isEqualTo(decoded.getNotBefore().toInstant().toString());
            assertThat(properties.required("notValidAfter").asText())
                    .isEqualTo(decoded.getNotAfter().toInstant().toString());
            assertThat(properties.required("certificateFormat").asText()).isEqualTo(format);
            assertThat(properties.required("serialNumber").asText()).isEqualTo("0285");
            // SHA-256 over DER TBSCertificate, excluding the signature, for both file encodings.
            assertThat(properties.required("fingerprint"))
                    .isEqualTo(
                            fingerprint(
                                    "34be8ae1437b36093cf93f85686d658fb4dc69da7cd1a03e746741a7005f587e"));
            assertThat(properties.has("certificateExtensions")).isFalse();

            // Follow each reference in the serialized report rather than matching component names.
            JsonNode key = resolve(report, properties.required("subjectPublicKeyRef").asText());
            JsonNode material = key.at("/cryptoProperties/relatedCryptoMaterialProperties");
            assertThat(material.required("type").asText()).isEqualTo("public-key");
            assertThat(Base64.getDecoder().decode(material.required("value").asText()))
                    .containsExactly(decoded.getPublicKey().getEncoded());
            assertThat(material.required("fingerprint")).isEqualTo(fingerprint(SUBJECT_KEY_SHA256));
            JsonNode keyAlgorithm = resolve(report, material.required("algorithmRef").asText());
            assertThat(keyAlgorithm.required("name").asText()).isEqualTo("ECDSA-secp256r1");
            JsonNode signature =
                    resolve(report, properties.required("signatureAlgorithmRef").asText());
            assertThat(signature.required("name").asText()).isEqualTo("RSA-PKCS1-1.5-SHA-256");
            assertThat(signature.at("/cryptoProperties/oid").asText())
                    .isEqualTo(decoded.getSigAlgOID());
            assertThat(signature.required("bom-ref"))
                    .isNotEqualTo(keyAlgorithm.required("bom-ref"));
            assertDependencies(report, emitted, key, signature);
            assertDependencies(report, key, keyAlgorithm);

            // File-only DER evidence has no invented line, offset, or source context.
            var occurrence = json.createObjectNode().put("location", path);
            if (format.equals("PEM")) {
                occurrence.put("line", 1).put("offset", 0);
            }
            assertThat(emitted.at("/evidence/occurrences"))
                    .isEqualTo(json.createArrayNode().add(occurrence));
            assertThat(
                            components(report)
                                    .filter(component ->
                                            "certificate"
                                                    .equals(
                                                            component
                                                                    .at(
                                                                            "/cryptoProperties/assetType")
                                                                    .asText()))
                                    .count())
                    .isEqualTo(1);
        }

        // Encoding changes neither decoded metadata nor the public key and signature reached.
        JsonNode pem = certificateProperties(reports.getFirst());
        JsonNode der = certificateProperties(reports.getLast());
        for (String field :
                List.of("subjectName", "issuerName", "notValidBefore", "notValidAfter")) {
            assertThat(pem.required(field)).isEqualTo(der.required(field));
        }
        for (String role : List.of("subjectPublicKeyRef", "signatureAlgorithmRef")) {
            JsonNode pemAsset = resolve(reports.getFirst(), pem.required(role).asText());
            JsonNode derAsset = resolve(reports.getLast(), der.required(role).asText());
            assertThat(pemAsset.required("name").asText().split("@")[0])
                    .isEqualTo(derAsset.required("name").asText().split("@")[0]);
            assertThat(pemAsset.at("/cryptoProperties/relatedCryptoMaterialProperties/value"))
                    .isEqualTo(
                            derAsset.at("/cryptoProperties/relatedCryptoMaterialProperties/value"));
        }
    }

    @Test
    void doesNotInferMissingRelationshipsFromOtherAssetsAtTheSameLocation() throws Exception {
        // Nearby keys and algorithms are context, not evidence of certificate relationships.
        DetectionLocation location = new DetectionLocation("certificates/unknown.der");
        Certificate certificate =
                new Certificate(location, null, null, null, null, null, null, null, null);
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(
                List.of(
                        certificate,
                        new PublicKey(location, "DER", new ECDSA(location)),
                        new RSA(Signature.class, location)));
        JsonNode report = document(output);

        // Unknown metadata stays absent even though plausible target components exist.
        assertThat(certificateProperties(report).size()).isZero();
        JsonNode emitted = resolve(report, certificate.getUuid().toString());
        assertDependencies(report, emitted);
    }

    private JsonNode document(CBOMOutputFile output) throws Exception {
        // Validate the document written using the output file's own schema version.
        Path file = Files.createTempFile(tempDir, "cbom-", ".json");
        output.saveTo(file.toFile());
        String serialized = Files.readString(file);
        assertThat(new JsonParser().validate(serialized, output.getOptions().specVersion()))
                .isEmpty();
        return json.readTree(serialized);
    }

    private Stream<JsonNode> components(JsonNode report) {
        return StreamSupport.stream(report.required("components").spliterator(), false);
    }

    private JsonNode certificateProperties(JsonNode report) {
        return components(report)
                .filter(component ->
                        "certificate".equals(component.at("/cryptoProperties/assetType").asText()))
                .findFirst()
                .orElseThrow()
                .at("/cryptoProperties/certificateProperties");
    }

    private JsonNode resolve(JsonNode report, String ref) {
        List<JsonNode> matches =
                components(report)
                        .filter(component -> ref.equals(component.required("bom-ref").asText()))
                        .toList();
        assertThat(matches).hasSize(1);
        return matches.getFirst();
    }

    private void assertCertificateLinks(
            JsonNode report, Certificate certificate, Certificate... issuers) {
        JsonNode emitted = resolve(report, certificate.getUuid().toString());
        JsonNode properties = emitted.at("/cryptoProperties/certificateProperties");
        String key = properties.required("subjectPublicKeyRef").asText();
        String signature = properties.required("signatureAlgorithmRef").asText();
        List<JsonNode> targets =
                new ArrayList<>(List.of(resolve(report, key), resolve(report, signature)));
        List<JsonNode> links = new ArrayList<>();
        links.add(json.createObjectNode().put("type", "publicKey").put("ref", key));
        links.add(json.createObjectNode().put("type", "algorithm").put("ref", signature));
        for (Certificate issuer : issuers) {
            String ref = issuer.getUuid().toString();
            targets.add(resolve(report, ref));
            links.add(json.createObjectNode().put("type", "issuer").put("ref", ref));
        }
        assertDependencies(report, emitted, targets.toArray(JsonNode[]::new));
        if (report.required("specVersion").asText().equals("1.6")) {
            assertThat(report.findValues("relatedCryptographicAssets")).isEmpty();
        } else {
            // The subject key and signature algorithm come first, then issuers in added order.
            assertThat(properties.required("relatedCryptographicAssets").elements())
                    .toIterable()
                    .containsExactlyElementsOf(links);
        }
    }

    private void assertDependencies(JsonNode report, JsonNode parent, JsonNode... children) {
        // Follow the dependency graph too, including deduplication when a node is added twice.
        List<JsonNode> dependencies =
                StreamSupport.stream(report.required("dependencies").spliterator(), false)
                        .filter(dependency ->
                                dependency.required("ref").equals(parent.required("bom-ref")))
                        .toList();
        if (children.length == 0) {
            assertThat(dependencies).isEmpty();
            return;
        }
        assertThat(dependencies).hasSize(1);
        List<String> refs =
                StreamSupport.stream(
                                dependencies.getFirst().required("dependsOn").spliterator(), false)
                        .map(JsonNode::asText)
                        .toList();
        assertThat(refs)
                .containsExactlyInAnyOrder(
                        java.util.Arrays.stream(children)
                                .map(child -> child.required("bom-ref").asText())
                                .toArray(String[]::new));
    }
}
