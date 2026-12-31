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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.PackageURL;
import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaCipherMapper;
import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.mapper.openpgp.OpenPgpPublicKeyMapper;
import com.ibm.mapper.mapper.openssl.OpenSslTlsMapper;
import com.ibm.mapper.mapper.ssl.CipherSuiteMapper;
import com.ibm.mapper.mapper.ssl.NamedGroupMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.ANSIX931;
import com.ibm.mapper.model.algorithms.ANSIX942;
import com.ibm.mapper.model.algorithms.ANSIX963;
import com.ibm.mapper.model.algorithms.ClassicMcEliece;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.HSS;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.algorithms.X448;
import com.ibm.mapper.model.algorithms.ies.ECIES;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.curves.Secp256k1;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Sect163k1;
import com.ibm.mapper.model.curves.Sect571r1;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.padding.PKCS1;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.StreamSupport;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

class CBOMVersionTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("Example.java", 10, 2);
    private final ObjectMapper json = new ObjectMapper();
    @TempDir Path directory;

    @Test
    void directConstructionUsesTheLatestSupportedVersion() throws Exception {
        final CBOMOutputFile output = new CBOMOutputFile();
        output.add(
                List.of(
                        new AES(KeyWrap.class, LOCATION),
                        new JcaCipherMapper().parse("DESedeWrap", LOCATION).orElseThrow()));
        final JsonNode report = save(output, CBOMOptions.SUPPORTED_VERSIONS.getLast());
        assertThat(algorithm(report, "AES").required("primitive").asText()).isEqualTo("key-wrap");
        assertThat(algorithm(report, "3DES").required("primitive").asText()).isEqualTo("key-wrap");
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void savesTheSelectedSchemaAndKeepsTheSubjectAndBehaviors(Version version) throws Exception {
        final CBOMOptions options =
                CBOMOptions.builder()
                        .specVersion(version)
                        .subject(new PackageURL("pkg:generic/example@1.0"))
                        .behaviorsEnabled(true)
                        .build();
        final CBOMOutputFile output =
                new CBOMOutputFileFactory(options)
                        .createOutputFormat(
                                List.of(
                                        new ECDSA(new Secp256r1(LOCATION), LOCATION),
                                        new AES(KeyWrap.class, LOCATION),
                                        new Protocol("DTLSv1.2", LOCATION)));

        assertThat(output.getBom().getSpecVersion()).isEqualTo(version.getVersionString());
        final JsonNode report = save(output, version);
        assertThat(report.at("/metadata/component/purl").asText())
                .isEqualTo("pkg:generic/example@1.0");
        assertThat(report.at("/metadata/component/properties").findValuesAsText("name"))
                .contains("cbomkit:behaviors");
        final JsonNode ec = algorithm(report, "ECDSA-secp256r1");
        final JsonNode dtls = named(report, "DTLSv1.2").at("/cryptoProperties/protocolProperties");
        final JsonNode aes = algorithm(report, "AES");
        assertThat(ec.required("curve").asText()).isEqualTo("secp256r1");

        if (version == Version.VERSION_16) {
            assertThat(report.findValues("ellipticCurve")).isEmpty();
            assertThat(report.findValues("algorithmFamily")).isEmpty();
            assertThat(aes.required("primitive").asText()).isEqualTo("other");
            assertThat(dtls.required("type").asText()).isEqualTo("other");
            return;
        }

        assertThat(aes.required("primitive").asText()).isEqualTo("key-wrap");
        assertThat(aes.required("algorithmFamily").asText()).isEqualTo("AES");
        assertThat(dtls.required("type").asText()).isEqualTo("dtls");
        assertThat(dtls.required("version").asText()).isEqualTo("1.2");
        assertThat(ec.required("ellipticCurve").asText()).isEqualTo("nist/P-256");
        assertThat(ec.required("algorithmFamily").asText()).isEqualTo("ECDSA");
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void publicKeyReferencesElGamalWithTheSuppliedKeyLength(Version version) throws Exception {
        final Algorithm algorithm =
                (Algorithm)
                        new JcaAlgorithmMapper()
                                .parse("OID.1.3.14.7.2.1.1", LOCATION)
                                .orElseThrow();
        algorithm.put(new KeyLength(2048, LOCATION));
        final PublicKey key = new PublicKey(LOCATION, "DER", algorithm);
        final CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(key));

        final JsonNode report = save(output, version);
        assertPublicKeyAlgorithm(report, key, "ElGamal-2048", "pke");
        assertThat(named(report, "ElGamal-2048").at("/cryptoProperties/oid").asText())
                .isEqualTo("1.3.14.7.2.1.1");
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void ecKeyWithoutKnownUseHasAnUnknownPrimitive(Version version) throws Exception {
        final Algorithm p256 =
                new JcaCurveMapper().parse("1.2.840.10045.3.1.7", LOCATION).orElseThrow();
        p256.put(new KeyGeneration(LOCATION));
        final PublicKey key = new PublicKey(LOCATION, "DER", p256);
        final Algorithm generic =
                (Algorithm) new JcaAlgorithmMapper().parse("EC", LOCATION).orElseThrow();
        final CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(
                                List.of(
                                        key,
                                        generic,
                                        new ECDSA(new Secp256r1(LOCATION), LOCATION),
                                        new ECDH(new Secp256r1(LOCATION)),
                                        new ECIES(LOCATION)));

        final JsonNode report = save(output, version);
        assertPublicKeyAlgorithm(report, key, "EC-secp256r1", "unknown");
        assertThat(named(report, "EC-secp256r1").at("/cryptoProperties/oid").asText())
                .isEqualTo("1.2.840.10045.2.1");
        final JsonNode ec = algorithm(report, "EC-secp256r1");
        assertThat(ec.required("curve").asText()).isEqualTo("secp256r1");
        assertThat(ec.required("cryptoFunctions")).extracting(JsonNode::asText).contains("keygen");
        if (version == Version.VERSION_17) {
            assertThat(ec.required("ellipticCurve").asText()).isEqualTo("nist/P-256");
        }
        assertThat(algorithm(report, "EC").required("primitive").asText()).isEqualTo("unknown");
        assertThat(algorithm(report, "ECDSA-secp256r1").required("primitive").asText())
                .isEqualTo("signature");
        assertThat(algorithm(report, "ECDH-secp256r1").required("primitive").asText())
                .isEqualTo("key-agree");
        assertThat(algorithm(report, "ECIES").required("primitive").asText()).isEqualTo("pke");
    }

    @Test
    void ecKeyThatEncryptsKeepsItsPrimitiveInAnyOrder() throws Exception {
        final EllipticCurveAlgorithm generated = new EllipticCurveAlgorithm(LOCATION);
        generated.put(new KeyGeneration(LOCATION));
        final EllipticCurveAlgorithm encrypts = new EllipticCurveAlgorithm(LOCATION);
        encrypts.put(new Encrypt(LOCATION));
        for (List<INode> nodes :
                List.<List<INode>>of(List.of(generated, encrypts), List.of(encrypts, generated))) {
            final JsonNode report = save(factory17().createOutputFormat(nodes), Version.VERSION_17);
            assertThat(algorithm(report, "EC").path("primitive").asText()).isEqualTo("pke");
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void openPgpKeysReferenceDistinctSigningAndAgreementAlgorithms(Version version)
            throws Exception {
        final OpenPgpPublicKeyMapper mapper = new OpenPgpPublicKeyMapper();
        final Algorithm p256 =
                new JcaCurveMapper().parse("1.2.840.10045.3.1.7", LOCATION).orElseThrow();
        final PublicKey signing = new PublicKey(LOCATION, "OpenPGP", mapper.resolve(19, p256));
        final PublicKey agreement = new PublicKey(LOCATION, "OpenPGP", mapper.resolve(18, p256));
        final PublicKey legacy =
                new PublicKey(LOCATION, "OpenPGP", mapper.resolve(18, new X25519(LOCATION)));
        final CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(signing, agreement, legacy));

        final JsonNode report = save(output, version);
        assertPublicKeyAlgorithm(report, signing, "ECDSA-secp256r1", "signature");
        assertPublicKeyAlgorithm(report, agreement, "ECDH-secp256r1", "key-agree");
        assertPublicKeyAlgorithm(report, legacy, "x25519", "key-agree");
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void certificateLinksDistinguishIssuerSignatureAndSubjectKey(Version version) throws Exception {
        final PublicKey key = new PublicKey(LOCATION, "DER", new ECDSA(LOCATION));
        final Certificate certificate =
                new Certificate(
                        LOCATION,
                        "leaf",
                        null,
                        null,
                        null,
                        null,
                        "PEM",
                        key,
                        new RSA(Signature.class, LOCATION));
        final CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(List.of(certificate));
        output.getBom();
        output.add(List.of(certificate.deepCopy()));
        final JsonNode report = save(output, version);
        final JsonNode cert =
                named(report, "certificate@id:leaf").at("/cryptoProperties/certificateProperties");
        final JsonNode material =
                namedByRef(report, key.getUuid().toString())
                        .at("/cryptoProperties/relatedCryptoMaterialProperties");
        final JsonNode ec = named(report, "ECDSA");
        final JsonNode signature = named(report, "RSA-PKCS1-1.5");
        assertThat(cert.required("signatureAlgorithmRef")).isEqualTo(signature.required("bom-ref"));
        assertThat(cert.required("subjectPublicKeyRef").asText())
                .isEqualTo(key.getUuid().toString());
        assertThat(material.required("algorithmRef")).isEqualTo(ec.required("bom-ref"));
        if (version == Version.VERSION_16) {
            assertThat(report.findValues("relatedCryptographicAssets")).isEmpty();
            return;
        }
        assertThat(algorithm(report, "RSA-PKCS1-1.5").required("algorithmFamily").asText())
                .isEqualTo("RSASSA-PKCS1");
        assertThat(cert.required("relatedCryptographicAssets").elements())
                .toIterable()
                .containsExactlyInAnyOrder(
                        link("publicKey", cert.required("subjectPublicKeyRef")),
                        link("algorithm", signature.required("bom-ref")));
        assertThat(material.required("relatedCryptographicAssets").elements())
                .toIterable()
                .containsExactly(link("algorithm", ec.required("bom-ref")));
    }

    @Test
    void protocolLinksUseTheMergedReferencesEvenAfterAnIntermediateRead() throws Exception {
        final TLS first = new TLS(LOCATION);
        first.put(new X25519(LOCATION));
        final TLS second = new TLS(LOCATION);
        second.put(new MLKEM(768, LOCATION));
        final CBOMOutputFile output = factory17().createOutputFormat(List.of(first));
        output.getBom();
        output.add(List.of(second, first));
        final JsonNode report = save(output, Version.VERSION_17);
        final JsonNode tls = named(report, "TLS").at("/cryptoProperties/protocolProperties");
        final JsonNode exchange = named(report, "x25519").required("bom-ref");
        final JsonNode kem = named(report, "ML-KEM-768").required("bom-ref");
        assertThat(algorithm(report, "ML-KEM-768").required("algorithmFamily").asText())
                .isEqualTo("ML-KEM");
        assertThat(tls.required("cryptoRefArray").elements())
                .toIterable()
                .containsExactlyInAnyOrder(exchange, kem);
        assertThat(tls.required("relatedCryptographicAssets").elements())
                .toIterable()
                .containsExactlyInAnyOrder(link("algorithm", exchange), link("algorithm", kem));
    }

    @Test
    void groupsBySuppliedIdentityAcrossVersionsAndByNameForSettings() throws Exception {
        final DetectionLocation shared = DetectionLocation.nonFile("192.0.2.1:443");
        final String a = "192.0.2.1:443 sni=a.example.test";
        final String b = "192.0.2.1:443 sni=b.example.test";
        final var tls13 = new com.ibm.mapper.model.Version("1.3", shared);
        final var tls12 = new com.ibm.mapper.model.Version("1.2", shared);
        final TLS source = new TLS(new com.ibm.mapper.model.Version("1.3", LOCATION), " ");
        final TLS setting =
                new OpenSslTlsMapper()
                        .protocolBound("TLSv1.3", new DetectionLocation("openssl.cnf"))
                        .orElseThrow();
        final CBOMOutputFile output =
                factory17()
                        .createOutputFormat(
                                List.of(
                                        new TLS(tls13, a),
                                        new TLS(tls13, b),
                                        new TLS(tls12, a),
                                        source,
                                        setting));

        final JsonNode report = save(output, Version.VERSION_17);
        assertThat(report.findValues("protocolProperties")).hasSize(3);
        // Only the two observations of a.example.test disagree on the negotiated version.
        final String version = "/cryptoProperties/protocolProperties/version";
        assertThat(named(report, "protocol@id:" + a).at(version).isMissingNode()).isTrue();
        assertThat(named(report, "protocol@id:" + b).at(version).asText()).isEqualTo("1.3");
        assertThat(
                        named(report, "TLSv1.3")
                                .at("/evidence/occurrences")
                                .findValuesAsText("location"))
                .containsExactly("Example.java", "openssl.cnf");
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsGroupsAndPresentedChainsSpecificToEachEndpoint(Version version) throws Exception {
        final DetectionLocation a = DetectionLocation.nonFile("a.example.test:443");
        final DetectionLocation b = DetectionLocation.nonFile("b.example.test:443");
        final TLS first = endpoint(a, "X25519MLKEM768");
        first.put(certificate(a, "leafA"));
        first.put(certificate(a, "intermediate"));
        final TLS second = endpoint(b, "secp256r1");
        second.put(certificate(b, "leafB"));

        // The intermediate was already reported from a file, with a different occurrence UUID.
        final Certificate bundled = certificate(new DetectionLocation("ca.pem"), "intermediate");
        final CBOMOptions options =
                CBOMOptions.builder().projectDirectory(directory).specVersion(version).build();
        final CBOMOutputFile output =
                new CBOMOutputFileFactory(options)
                        .createOutputFormat(List.of(bundled, first, second));
        output.getBom();
        output.add(List.of(first.deepCopy()));

        final JsonNode report = save(output, version);
        assertThat(report.findValues("protocolProperties")).hasSize(2);
        assertThat(report.findValues("certificateProperties")).hasSize(3);
        assertEndpoint(
                report,
                "a.example.test:443",
                "X25519MLKEM768",
                "certificate@id:leafA",
                "certificate@id:intermediate");
        assertEndpoint(report, "b.example.test:443", "secp256r1", "certificate@id:leafB");
        assertThat(report.required("dependencies")).hasSize(2);
        for (JsonNode dependency : report.required("dependencies")) {
            final JsonNode parent = namedByRef(report, dependency.required("ref").asText());
            assertThat(dependency.required("dependsOn"))
                    .isEqualTo(parent.at("/cryptoProperties/protocolProperties/cryptoRefArray"));
        }
    }

    private TLS endpoint(DetectionLocation location, String group) {
        final TLS tls =
                new TLS(new com.ibm.mapper.model.Version("1.3", location), location.filePath());
        tls.put(new NamedGroupMapper().parse(group, location).orElseThrow());
        final CipherSuite suite =
                new CipherSuiteMapper()
                        .parseOpenSsl("TLS_AES_128_GCM_SHA256", location)
                        .orElseThrow();
        tls.put(new CipherSuiteCollection(List.of(suite)));
        return tls;
    }

    private Certificate certificate(DetectionLocation location, String identity) {
        return new Certificate(location, identity, null, null, null, null, "DER", null, null);
    }

    private void assertEndpoint(JsonNode report, String endpoint, String group, String... chain) {
        final JsonNode component = named(report, "protocol@id:" + endpoint);
        assertThat(component.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactly(endpoint);
        assertThat(component.at("/evidence/occurrences/0/additionalContext").asText())
                .isEqualTo(group);
        final JsonNode protocol = component.at("/cryptoProperties/protocolProperties");
        assertThat(protocol.required("type").asText()).isEqualTo("tls");
        assertThat(protocol.required("version").asText()).isEqualTo("1.3");
        final JsonNode suite = protocol.at("/cipherSuites/0");
        final JsonNode refs = protocol.required("cryptoRefArray");
        assertThat(refs).containsAll(suite.required("algorithms"));
        final List<String> certificates = new ArrayList<>();
        final List<JsonNode> links = new ArrayList<>();
        for (JsonNode ref : refs) {
            final JsonNode target = namedByRef(report, ref.asText());
            final String type = target.at("/cryptoProperties/assetType").asText();
            if (type.equals("certificate")) {
                certificates.add(target.required("name").asText());
            }
            links.add(link(type, ref));
        }
        assertThat(certificates).containsExactly(chain);
        if (report.required("specVersion").asText().equals("1.7")) {
            assertThat(suite.required("tlsGroups"))
                    .extracting(JsonNode::asText)
                    .containsExactly(group);
            assertThat(protocol.required("relatedCryptographicAssets"))
                    .containsExactlyElementsOf(links);
        } else {
            assertThat(suite.has("tlsGroups")).isFalse();
            assertThat(protocol.has("relatedCryptographicAssets")).isFalse();
        }
    }

    @Test
    void usesRegistryIdentifiersOnlyWhenTheSchemeIsKnown() throws Exception {
        final RSA oaep = new RSA(LOCATION);
        oaep.put(new OAEP(LOCATION));
        final RSA pkcs1 = new RSA(2048, LOCATION);
        pkcs1.put(new PKCS1(LOCATION));
        final CBOMOutputFile output =
                factory17()
                        .createOutputFormat(
                                List.of(
                                        oaep,
                                        pkcs1,
                                        new RSA(LOCATION),
                                        new RSAssaPSS(LOCATION),
                                        new HMAC(new SHA2(256, LOCATION)),
                                        new X448(LOCATION),
                                        new Ed25519(LOCATION),
                                        new ECDSA(
                                                new EllipticCurve("Brainpoolp256r1", LOCATION),
                                                LOCATION),
                                        new EllipticCurveAlgorithm(LOCATION),
                                        new Algorithm("AES-lookalike", Signature.class, LOCATION)));
        final JsonNode report = save(output, Version.VERSION_17);
        assertThat(algorithm(report, "RSA-OAEP").path("algorithmFamily").asText())
                .isEqualTo("RSAES-OAEP");
        assertThat(algorithm(report, "RSA-2048").path("algorithmFamily").asText())
                .isEqualTo("RSAES-PKCS1");
        assertThat(algorithm(report, "RSA-PSS").path("algorithmFamily").asText())
                .isEqualTo("RSASSA-PSS");
        assertThat(algorithm(report, "HMAC-SHA-256").path("algorithmFamily").asText())
                .isEqualTo("HMAC");
        assertThat(algorithm(report, "SHA-256").path("algorithmFamily").asText())
                .isEqualTo("SHA-2");
        assertThat(algorithm(report, "x448").path("algorithmFamily").asText()).isEqualTo("ECDH");
        assertThat(algorithm(report, "x448").path("ellipticCurve").asText())
                .isEqualTo("other/Curve448");
        assertThat(algorithm(report, "Ed25519").path("algorithmFamily").asText())
                .isEqualTo("EdDSA");
        assertThat(algorithm(report, "Ed25519").path("ellipticCurve").asText())
                .isEqualTo("other/Ed25519");
        assertThat(algorithm(report, "ECDSA-Brainpoolp256r1").path("ellipticCurve").asText())
                .isEqualTo("brainpool/brainpoolP256r1");
        for (String name : List.of("RSA", "EC", "AES-lookalike")) {
            assertThat(algorithm(report, name).has("algorithmFamily")).as(name).isFalse();
        }
    }

    @Test
    void resolvesShortAndQualifiedCurveNamesWithoutLosingEmbeddedSlashes() throws Exception {
        final CBOMOutputFile output =
                factory17()
                        .createOutputFormat(
                                List.of(
                                        new ECDSA(new EllipticCurve("mnt2/1", LOCATION), LOCATION),
                                        new ECDSA(
                                                new EllipticCurve("MNT/mnt2/1", LOCATION),
                                                LOCATION),
                                        new ECDSA(
                                                new EllipticCurve("unknown/mnt2/1", LOCATION),
                                                LOCATION)));
        final JsonNode report = save(output, Version.VERSION_17);
        for (String name : List.of("ECDSA-mnt2/1", "ECDSA-MNT/mnt2/1")) {
            assertThat(algorithm(report, name).required("ellipticCurve").asText())
                    .isEqualTo("mnt/mnt2/1");
        }
        assertThat(algorithm(report, "ECDSA-unknown/mnt2/1").has("ellipticCurve")).isFalse();
    }

    @Test
    void preservesDistinctEcVariantsAndKeepsUnknownCurvesAsText() throws Exception {
        // The EC nodes share a name and a location but have different roles and curves.
        final EllipticCurveAlgorithm signer =
                new EllipticCurveAlgorithm(Signature.class, new EllipticCurveAlgorithm(LOCATION));
        signer.put(new Secp256r1(LOCATION));
        final EllipticCurveAlgorithm exchange =
                new EllipticCurveAlgorithm(
                        KeyAgreement.class, new EllipticCurveAlgorithm(LOCATION));
        exchange.put(new EllipticCurve("P-384", LOCATION));
        final CBOMOutputFile output =
                factory17()
                        .createOutputFormat(
                                List.of(
                                        signer,
                                        exchange,
                                        signer.deepCopy(),
                                        new ECDSA(
                                                new EllipticCurve("custom", LOCATION), LOCATION)));
        final JsonNode report = save(output, Version.VERSION_17);

        // Only the duplicate signer merges. Each EC component retains its registry identifiers.
        assertThat(report.required("components"))
                .filteredOn(c -> "EC".equals(c.required("name").asText()))
                .extracting(
                        c -> c.at("/cryptoProperties/algorithmProperties/algorithmFamily").asText(),
                        c -> c.at("/cryptoProperties/algorithmProperties/ellipticCurve").asText())
                .containsExactlyInAnyOrder(
                        tuple("ECDSA", "nist/P-256"), tuple("ECDH", "nist/P-384"));
        assertThat(algorithm(report, "ECDSA-custom").has("ellipticCurve")).isFalse();
        assertThat(algorithm(report, "ECDSA-custom").path("curve").asText()).isEqualTo("custom");
    }

    @Test
    void protectingAlgorithmDoesNotBecomeTheKeysAlgorithm() throws Exception {
        final PrivateKey key =
                new PrivateKey(LOCATION, "PKCS#8", null, new SecuredBy(new AES(LOCATION)));
        final JsonNode report =
                save(factory17().createOutputFormat(List.of(key)), Version.VERSION_17);
        final JsonNode material =
                namedByRef(report, key.getUuid().toString())
                        .at("/cryptoProperties/relatedCryptoMaterialProperties");
        assertThat(material.at("/securedBy/algorithmRef"))
                .isEqualTo(named(report, "AES").required("bom-ref"));
        assertThat(material.has("relatedCryptographicAssets")).isFalse();
    }

    @Test
    void rsaThatOnlySignsIsNeverAnEncryptionFamily() throws Exception {
        // The enricher makes such a node a signature. Without it the family stays unknown.
        final RSA signs = new RSA(LOCATION);
        signs.put(new PKCS1(LOCATION));
        signs.put(new Sign(LOCATION));
        final RSA both = new RSA(2048, LOCATION);
        both.put(new OAEP(LOCATION));
        both.put(new Verify(LOCATION));
        both.put(new Encrypt(LOCATION));
        final RSA encrypts = new RSA(3072, LOCATION);
        encrypts.put(new PKCS1(LOCATION));
        encrypts.put(new Encrypt(LOCATION));
        final JsonNode report =
                save(
                        factory17().createOutputFormat(List.of(signs, both, encrypts)),
                        Version.VERSION_17);
        assertThat(algorithm(report, "RSA").has("algorithmFamily")).isFalse();
        assertThat(algorithm(report, "RSA-OAEP-2048").has("algorithmFamily")).isFalse();
        assertThat(algorithm(report, "RSA-3072").path("algorithmFamily").asText())
                .isEqualTo("RSAES-PKCS1");
    }

    @Test
    void namesCurvesWithTheRegistrysPrimaryIdentifier() throws Exception {
        final CBOMOutputFile output =
                factory17()
                        .createOutputFormat(
                                List.of(
                                        new ECDSA(new Secp256r1(LOCATION), LOCATION),
                                        new ECDSA(new Sect163k1(LOCATION), LOCATION),
                                        new ECDSA(new Sect571r1(LOCATION), LOCATION),
                                        new ECDSA(new Secp256k1(LOCATION), LOCATION),
                                        new ECDSA(
                                                new EllipticCurve("x962/prime256v1", LOCATION),
                                                LOCATION),
                                        new Ed448(LOCATION)));
        final JsonNode report = save(output, Version.VERSION_17);
        assertThat(algorithm(report, "ECDSA-secp256r1").path("ellipticCurve").asText())
                .isEqualTo("nist/P-256");
        assertThat(algorithm(report, "ECDSA-sect163k1").path("ellipticCurve").asText())
                .isEqualTo("nist/K-163");
        assertThat(algorithm(report, "ECDSA-sect571r1").path("ellipticCurve").asText())
                .isEqualTo("nist/B-571");
        // secp256k1 has no NIST name, so its SECG identifier is the primary one.
        assertThat(algorithm(report, "ECDSA-secp256k1").path("ellipticCurve").asText())
                .isEqualTo("secg/secp256k1");
        // A qualified name is the caller's explicit choice.
        assertThat(algorithm(report, "ECDSA-x962/prime256v1").path("ellipticCurve").asText())
                .isEqualTo("x962/prime256v1");
        assertThat(algorithm(report, "Ed448").path("ellipticCurve").asText())
                .isEqualTo("other/Ed448");
        // The deprecated free-text field keeps the mapper's name.
        assertThat(algorithm(report, "ECDSA-sect163k1").path("curve").asText())
                .isEqualTo("sect163k1");
    }

    @Test
    void mapsMapperNamesToTheirRegistryFamilies() throws Exception {
        final CBOMOutputFile output =
                factory17()
                        .createOutputFormat(
                                List.of(
                                        new HSS(LOCATION),
                                        new ANSIX942(LOCATION),
                                        new ANSIX963(LOCATION),
                                        new ANSIX931(LOCATION),
                                        new ClassicMcEliece(LOCATION)));
        final JsonNode report = save(output, Version.VERSION_17);
        assertThat(algorithm(report, "HSS").path("algorithmFamily").asText()).isEqualTo("LMS");
        // Core does not ship these registry families yet. Report them once it does, and never
        // before, since the bundled schema would reject them.
        final List<String> families = registryFamilies();
        for (String name :
                List.of("ANSI-KDF-X9.42", "ANSI-KDF-X9.63", "ANSI X9.31", "Classic McEliece")) {
            final JsonNode properties = algorithm(report, name);
            final String expected =
                    switch (name) {
                        case "ANSI X9.31" -> "RSA-X931";
                        case "Classic McEliece" -> "Classic-McEliece";
                        default -> "ANSI-KDF";
                    };
            if (families.contains(expected)) {
                assertThat(properties.path("algorithmFamily").asText())
                        .as(name)
                        .isEqualTo(expected);
            } else {
                assertThat(properties.has("algorithmFamily")).as(name).isFalse();
            }
        }
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void statesConfiguredNamedGroupsOnTheCipherSuites(Version version) throws Exception {
        final NamedGroup hybrid = new NamedGroup("X25519MLKEM768", LOCATION);
        hybrid.put(new X25519(LOCATION));
        hybrid.put(new MLKEM(768, LOCATION));
        final TLS suites = new TLS(LOCATION);
        suites.put(
                new CipherSuiteCollection(
                        List.of(
                                new CipherSuite("TLS_AES_128_GCM_SHA256", LOCATION),
                                new CipherSuite("TLS_AES_256_GCM_SHA384", LOCATION))));
        final CBOMOutputFile output =
                new CBOMOutputFileFactory(CBOMOptions.builder().specVersion(version).build())
                        .createOutputFormat(
                                List.of(
                                        new TLS(hybrid),
                                        new TLS(new NamedGroup("x25519", LOCATION)),
                                        new TLS(
                                                new com.ibm.mapper.model.Version(
                                                        "1.3", LOCATION))));
        // A report read before the suites arrive needs a temporary, unnamed 1.7 suite.
        final JsonNode initial =
                named(save(output, version), "TLS").at("/cryptoProperties/protocolProperties");
        if (version == Version.VERSION_17) {
            assertThat(initial.required("cipherSuites")).hasSize(1);
            assertThat(initial.at("/cipherSuites/0").has("name")).isFalse();
        } else {
            assertThat(initial.has("cipherSuites")).isFalse();
        }
        output.add(List.of(new TLS(new NamedGroup("X25519MLKEM768", LOCATION)), suites));
        final JsonNode report = save(output, version);
        final JsonNode tls = named(report, "TLS").at("/cryptoProperties/protocolProperties");
        final JsonNode tls13 = named(report, "TLSv1.3").at("/cryptoProperties/protocolProperties");
        assertThat(tls.required("cipherSuites")).hasSize(2);
        assertThat(tls.required("cipherSuites").findValuesAsText("name"))
                .containsExactly("TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384");
        if (version == Version.VERSION_16) {
            assertThat(report.findValues("tlsGroups")).isEmpty();
            return;
        }
        // The groups apply to every suite the configuration allows, each named once.
        for (JsonNode suite : tls.required("cipherSuites")) {
            assertThat(suite.required("tlsGroups").elements())
                    .toIterable()
                    .extracting(JsonNode::asText)
                    .containsExactly("X25519MLKEM768", "x25519");
        }
        assertThat(tls13.has("cipherSuites")).isFalse();
    }

    @Test
    void namedGroupsWithoutASuiteGetOneUnnamedSuite() throws Exception {
        final JsonNode report =
                save(
                        factory17()
                                .createOutputFormat(
                                        List.of(new TLS(new NamedGroup("secp384r1", LOCATION)))),
                        Version.VERSION_17);
        final JsonNode suites =
                named(report, "TLS").at("/cryptoProperties/protocolProperties/cipherSuites");
        assertThat(suites).hasSize(1);
        assertThat(suites.get(0).has("name")).isFalse();
        assertThat(suites.get(0).required("tlsGroups").get(0).asText()).isEqualTo("secp384r1");
    }

    @Test
    void linksNameTheirTargetInCamelCase() throws Exception {
        final TLS tls = new TLS(LOCATION);
        tls.put(new X25519(LOCATION));
        tls.put(new PrivateKey(new ECDSA(LOCATION)));
        final JsonNode report =
                save(factory17().createOutputFormat(List.of(tls)), Version.VERSION_17);
        final JsonNode links =
                named(report, "TLS")
                        .at("/cryptoProperties/protocolProperties/relatedCryptographicAssets");
        assertThat(links.findValuesAsText("type"))
                .containsExactlyInAnyOrder("algorithm", "privateKey");
    }

    @Test
    void rejectsSchemasBeforeCryptographicAssets() {
        assertThatThrownBy(() -> CBOMOptions.builder().specVersion(Version.VERSION_15).build())
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static List<String> registryFamilies() throws Exception {
        final JsonNode schema =
                new ObjectMapper()
                        .readTree(
                                JsonParser.class
                                        .getClassLoader()
                                        .getResource("cryptography-defs.schema.json"));
        return StreamSupport.stream(
                        schema.at("/definitions/algorithmFamiliesEnum/enum").spliterator(), false)
                .map(JsonNode::asText)
                .toList();
    }

    private CBOMOutputFileFactory factory17() {
        return new CBOMOutputFileFactory(
                CBOMOptions.builder().specVersion(Version.VERSION_17).build());
    }

    private JsonNode save(CBOMOutputFile output, Version version) throws Exception {
        final File file = directory.resolve("cbom.json").toFile();
        output.saveTo(file);
        final JsonNode report = json.readTree(file);
        assertThat(report.required("specVersion").asText()).isEqualTo(version.getVersionString());
        assertThat(new JsonParser().validate(report, version)).isEmpty();
        return report;
    }

    private JsonNode link(String type, JsonNode ref) {
        return json.createObjectNode().put("type", type).put("ref", ref.asText());
    }

    private JsonNode algorithm(JsonNode report, String name) {
        return named(report, name).at("/cryptoProperties/algorithmProperties");
    }

    private void assertPublicKeyAlgorithm(
            JsonNode report, PublicKey key, String name, String primitive) {
        final JsonNode material =
                namedByRef(report, key.getUuid().toString())
                        .at("/cryptoProperties/relatedCryptoMaterialProperties");
        final JsonNode target = namedByRef(report, material.required("algorithmRef").asText());
        assertThat(target.required("name").asText()).isEqualTo(name);
        assertThat(target.at("/cryptoProperties/algorithmProperties/primitive").asText())
                .isEqualTo(primitive);
    }

    private JsonNode named(JsonNode report, String name) {
        return component(report, "name", name);
    }

    private JsonNode namedByRef(JsonNode report, String ref) {
        return component(report, "bom-ref", ref);
    }

    private JsonNode component(JsonNode report, String field, String value) {
        for (JsonNode component : report.required("components")) {
            if (value.equals(component.required(field).asText())) {
                return component;
            }
        }
        throw new AssertionError("No component with " + field + " " + value);
    }
}
