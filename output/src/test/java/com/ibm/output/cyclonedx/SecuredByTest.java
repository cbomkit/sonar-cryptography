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
import com.ibm.mapper.mapper.jca.JcaCipherMapper;
import com.ibm.mapper.mapper.openpgp.OpenPgpCipherMapper;
import com.ibm.mapper.mapper.openpgp.OpenPgpS2kMapper.Specifier;
import com.ibm.mapper.mapper.openssh.OpenSshCipherMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.mapper.pkcs.Pkcs8PbeMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.BCryptPBKDF;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CTR;
import com.ibm.mapper.model.padding.PKCS5;
import com.ibm.mapper.model.padding.PKCS7;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

/**
 * Covers the algorithm that protects an encrypted private key, reported as {@code securedBy}.
 *
 * <p>The PKCS#8 fixture is an {@code EncryptedPrivateKeyInfo} protected by PBES2 with
 * PBKDF2-HMAC-SHA-256 and AES-256-CBC, as in cbomkit-theia's {@code encrypted_key/dir/pbes2.pem}.
 */
class SecuredByTest {
    private static final DetectionLocation KEY_LOCATION =
            new DetectionLocation("keys/pbes2.pem", 1, 0);
    private static final DetectionLocation ALGORITHM_LOCATION =
            new DetectionLocation("algorithms.txt");
    private static final String PBES2_NAME = "PBES2-AES-256-CBC";
    private static final String PBES2_OID = "1.2.840.113549.1.5.13";
    private static final String PADDING = "/cryptoProperties/algorithmProperties/padding";

    private final ObjectMapper json = new ObjectMapper();

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsJavaTripleDesPaddingSeparateFromUnspecifiedPemPadding(Version version)
            throws Exception {
        // The transformation names the mode and padding. The key supplies the length.
        DetectionLocation java = new DetectionLocation("Example.java", 12, 8);
        INode cipher = new JcaCipherMapper().parse("DESede/CBC/PKCS5Padding", java).orElseThrow();
        assertThat(cipher.hasChildOfType(KeyLength.class)).isEmpty();
        assertThat(cipher.hasChildOfType(Padding.class).map(INode::asString)).contains("PKCS5");
        cipher.put(new KeyLength(168, java));

        // The PEM header supplies the same cipher, length and mode, but leaves padding unknown.
        DetectionLocation pem = new DetectionLocation("keys/legacy.pem");
        Algorithm protection =
                (Algorithm)
                        new OpenSslCipherMapper().parseByName("DES-EDE3-CBC", pem).orElseThrow();
        PrivateKey key = new PrivateKey(pem, "PEM", null, new SecuredBy(protection));

        // Both components use the registry name. Each retains its own evidence and padding.
        JsonNode document = document(version, cipher, key);
        assertThat(document.required("components").size()).isEqualTo(3);
        JsonNode pemCipher = protectionCipher(document, key);
        JsonNode javaCipher =
                components(document)
                        .filter(c -> "pkcs5".equals(c.at(PADDING).asText()))
                        .findFirst()
                        .orElseThrow();
        assertThat(pemCipher.at(PADDING).isMissingNode()).isTrue();
        assertThat(pemCipher.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactly("keys/legacy.pem");
        assertThat(javaCipher.at("/evidence/occurrences").findValuesAsText("location"))
                .containsExactly("Example.java");
        for (JsonNode variant : List.of(javaCipher, pemCipher)) {
            assertThat(variant.required("name").asText()).isEqualTo("3DES-168-CBC");
            if (version == Version.VERSION_17) {
                final JsonNode properties = variant.at("/cryptoProperties/algorithmProperties");
                assertThat(properties.required("algorithmFamily").asText()).isEqualTo("3DES");
            }
        }
        assertReferencesResolve(document);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsExplicitTripleDesPaddingsSeparateWhenPemOmitsPadding(Version version)
            throws Exception {
        // Each key must keep its own protection reference despite the identical cipher names.
        final DetectionLocation a = new DetectionLocation("a.java");
        final DetectionLocation b = new DetectionLocation("b.cs");
        final DetectionLocation pem = new DetectionLocation("legacy.pem");
        final TripleDES pkcs5 = new TripleDES(168, new CBC(a), new PKCS5(a), a);
        final TripleDES pkcs7 = new TripleDES(168, new CBC(b), new PKCS7(b), b);
        final PrivateKey first = new PrivateKey(a, null, null, new SecuredBy(pkcs5));
        final PrivateKey second = new PrivateKey(b, null, null, new SecuredBy(pkcs7));
        final PrivateKey legacy =
                new PrivateKey(
                        pem, "PEM", null, new SecuredBy(new TripleDES(168, new CBC(pem), pem)));

        // A generic copy of the same Java cipher must resolve to the same component.
        final Algorithm recast = new Algorithm(pkcs5, BlockCipher.class);
        final JsonNode explicit = document(version, first, second, recast);
        assertThat(explicit.required("components").size()).isEqualTo(4);
        assertThat(explicit.required("components").findValuesAsText("padding"))
                .containsExactlyInAnyOrder("pkcs5", "pkcs7");

        // Report the PEM key first, last and between the two explicit variants.
        for (JsonNode report :
                List.of(
                        document(version, legacy, second, first),
                        document(version, second, first, legacy),
                        document(version, first, legacy, second))) {
            // Each protection reference must resolve to the padding reported for that key.
            assertThat(report.required("components").size()).isEqualTo(6);
            assertThat(protectionCipher(report, first).at(PADDING).asText()).isEqualTo("pkcs5");
            assertThat(protectionCipher(report, second).at(PADDING).asText()).isEqualTo("pkcs7");
            assertThat(protectionCipher(report, legacy).at(PADDING).isMissingNode()).isTrue();
            assertReferencesResolve(report);
        }

        // Registration leaves the caller's nodes untouched.
        assertThat(pkcs5.getPadding()).containsInstanceOf(PKCS5.class);
        assertThat(pkcs7.getPadding()).containsInstanceOf(PKCS7.class);
    }

    @Test
    void referencesTheEmittedPbes2ComponentWithItsKdfAndCipher() throws Exception {
        // The key algorithm is unknown; only the envelope's scheme is reported.
        PrivateKey key = new PrivateKey(KEY_LOCATION, "PKCS#8", null, new SecuredBy(pbes2()));
        JsonNode document = document(key);

        // The scheme is a component of its own, and securedBy resolves to it.
        JsonNode properties = rcm(key(document, "private-key"));
        JsonNode scheme = named(document, PBES2_NAME);
        assertThat(scheme.at("/cryptoProperties/oid").asText()).isEqualTo(PBES2_OID);
        assertThat(properties.at("/securedBy/algorithmRef").asText())
                .isEqualTo(scheme.required("bom-ref").asText());
        assertThat(properties.has("algorithmRef")).isFalse();
        assertThat(properties.required("format").asText()).isEqualTo("PKCS#8");

        // The scheme keeps its KDF and cipher, which keep their own parameters.
        JsonNode kdf = named(document, "PBKDF2-HMAC-SHA-256");
        JsonNode cipher = named(document, "AES-256-CBC");
        assertThat(kdf.at("/cryptoProperties/oid").asText()).isEqualTo("1.2.840.113549.1.5.12");
        assertThat(cipher.at("/cryptoProperties/oid").asText())
                .isEqualTo("2.16.840.1.101.3.4.1.42");
        assertThat(dependsOn(document, scheme))
                .containsExactlyInAnyOrder(
                        kdf.required("bom-ref").asText(), cipher.required("bom-ref").asText());
        assertThat(cipher.at("/cryptoProperties/algorithmProperties/mode").asText())
                .isEqualTo("cbc");
        JsonNode hmac = named(document, "HMAC-SHA-256");
        assertThat(hmac.at("/cryptoProperties/oid").asText()).isEqualTo("1.2.840.113549.2.9");
        assertThat(dependsOn(document, kdf)).containsExactly(hmac.required("bom-ref").asText());
        assertThat(dependsOn(document, hmac))
                .containsExactly(named(document, "SHA-256").required("bom-ref").asText());
        assertReferencesResolve(document);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsEachKeyLinkedToItsOwnPkcs12Scheme(Version version) throws Exception {
        String tripleDesOid = "1.2.840.113549.1.12.1.3";
        String rc2Oid = "1.2.840.113549.1.12.1.6";
        PrivateKey a = pkcs12Key("keys/a.pem", tripleDesOid);
        PrivateKey b = pkcs12Key("keys/b.pem", rc2Oid);

        JsonNode document = document(version, a, b);

        assertPkcs12Protection(document, a, "3DES-168-CBC", tripleDesOid);
        assertPkcs12Protection(document, b, "RC2-40-CBC", rc2Oid);
        assertReferencesResolve(document);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsEachOpenPgpKeyLinkedToEd25519AndItsProtectionCipher(Version version)
            throws Exception {
        PrivateKey cfb = openPgpKey("keys/cfb.pgp", 254, 7, 0, null);
        PrivateKey ocb = openPgpKey("keys/ocb.pgp", 253, 9, 2, new Specifier(101, 0, 0));
        INode openSsl =
                new OpenSslCipherMapper().parse("AES-256-OCB", ALGORITHM_LOCATION).orElseThrow();

        JsonNode document = document(version, cfb, ocb, openSsl);

        assertOpenPgpProtection(document, cfb, "AES-128-CFB", null);
        assertOpenPgpProtection(document, ocb, "AES-256-OCB", null);
        assertThat(
                        named(document, "AES-256-OCB")
                                .at("/evidence/occurrences")
                                .findValuesAsText("location"))
                .containsExactlyInAnyOrder("keys/ocb.pgp", "algorithms.txt");
        assertReferencesResolve(document);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsOpenPgpOctetCountsOnSeparateKdfsForTheSameCipher(Version version) throws Exception {
        PrivateKey first = openPgpKey("keys/a.pgp", 254, 7, 0, new Specifier(3, 8, 65_536));
        PrivateKey second = openPgpKey("keys/b.pgp", 254, 7, 0, new Specifier(3, 8, 131_072));

        JsonNode document = document(version, first, second);

        JsonNode a = named(document, "OpenPGP-S2K-Iterated-Salted-SHA-256-65536-octets");
        JsonNode b = named(document, "OpenPGP-S2K-Iterated-Salted-SHA-256-131072-octets");
        assertOpenPgpProtection(document, first, "AES-128-CFB", a);
        assertOpenPgpProtection(document, second, "AES-128-CFB", b);
        String digest = named(document, "SHA-256").required("bom-ref").asText();
        assertThat(dependsOn(document, a)).containsExactly(digest);
        assertThat(dependsOn(document, b)).containsExactly(digest);
        assertReferencesResolve(document);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsOpenPgpArgon2CostsOnSeparateKdfsForTheSameCipher(Version version) throws Exception {
        PrivateKey first = openPgpKey("keys/a.pgp", 253, 9, 2, Specifier.argon2(3, 4, 16));
        PrivateKey second = openPgpKey("keys/b.pgp", 253, 9, 2, Specifier.argon2(3, 4, 17));

        JsonNode document = document(version, first.deepCopy(), second);

        JsonNode a = named(document, "Argon2id-65536-3-4");
        JsonNode b = named(document, "Argon2id-131072-3-4");
        assertOpenPgpProtection(document, first, "AES-256-OCB", a);
        assertOpenPgpProtection(document, second, "AES-256-OCB", b);
        for (JsonNode kdf : List.of(a, b)) {
            assertThat(
                            kdf.at("/cryptoProperties/algorithmProperties/parameterSetIdentifier")
                                    .asText())
                    .isEqualTo("id");
        }
        assertReferencesResolve(document);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void keepsEachOpenSshKeyLinkedToItsOwnRoundCountForTheSameCipher(Version version)
            throws Exception {
        DetectionLocation first = new DetectionLocation("keys/id_ed25519");
        DetectionLocation second = new DetectionLocation("keys/backup/id_ed25519");
        PrivateKey key =
                openSshKey(new BCryptPBKDF(64, first), new AES(256, new CTR(first), first));
        PrivateKey backup =
                openSshKey(new BCryptPBKDF(16, second), new AES(256, new CTR(second), second));

        JsonNode document = document(version, key, backup);

        // The two keys share AES-256-CTR, but each depends on just its own KDF.
        JsonNode cipher = named(document, "AES-256-CTR");
        assertOpenSshProtection(version, document, key, cipher, "bcrypt_pbkdf-64", "64");
        assertOpenSshProtection(version, document, backup, cipher, "bcrypt_pbkdf-16", "16");
        if (version == Version.VERSION_17) {
            assertThat(cipher.at("/cryptoProperties/algorithmProperties/algorithmFamily").asText())
                    .isEqualTo("AES");
        }
        assertReferencesResolve(document);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void reportsOpenSshChaCha20Poly1305WithoutInventingRounds(Version version) throws Exception {
        DetectionLocation location = new DetectionLocation("keys/id_ed25519");
        Algorithm protection =
                new OpenSshCipherMapper()
                        .parse("chacha20-poly1305@openssh.com", location)
                        .orElseThrow();
        PrivateKey key = openSshKey(new BCryptPBKDF(location), protection);

        JsonNode document = document(version, key.deepCopy());

        JsonNode cipher = named(document, "ChaCha20-Poly1305");
        assertOpenSshProtection(version, document, key, cipher, "bcrypt_pbkdf", null);
        if (version == Version.VERSION_17) {
            assertThat(cipher.at("/cryptoProperties/algorithmProperties/algorithmFamily").asText())
                    .isEqualTo("ChaCha20");
        }
        assertReferencesResolve(document);
    }

    @Test
    void keepsTheKeyAlgorithmAndTheProtectingAlgorithmApart() throws Exception {
        // An RSA key exported inside a PBES2 envelope.
        PrivateKey key =
                new PrivateKey(
                        KEY_LOCATION,
                        "PKCS#8",
                        new RSA(2048, KEY_LOCATION),
                        new SecuredBy(pbes2()));
        JsonNode document = document(key);

        // Each reference names exactly one algorithm, and neither names the other.
        JsonNode properties = rcm(key(document, "private-key"));
        String rsa = named(document, "RSA-2048").required("bom-ref").asText();
        String scheme = named(document, PBES2_NAME).required("bom-ref").asText();
        assertThat(rsa).isNotEqualTo(scheme);
        assertThat(properties.required("algorithmRef").asText()).isEqualTo(rsa);
        assertThat(properties.at("/securedBy/algorithmRef").asText()).isEqualTo(scheme);

        // The key depends on both, while neither algorithm depends on the other.
        assertThat(dependsOn(document, key(document, "private-key")))
                .containsExactlyInAnyOrder(rsa, scheme);
        assertThat(dependsOn(document, named(document, PBES2_NAME))).doesNotContain(rsa);
        assertThat(dependsOn(document, named(document, "RSA-2048"))).doesNotContain(scheme);
        assertReferencesResolve(document);
    }

    @Test
    void omitsSecuredByWhenNoProtectingAlgorithmIsKnown() throws Exception {
        // A plain key and a key with an unknown algorithm are both left unprotected.
        JsonNode document =
                document(
                        new PrivateKey(KEY_LOCATION, "PEM", new RSA(2048, ALGORITHM_LOCATION)),
                        new PublicKey(KEY_LOCATION, "PEM"));

        // No protection is invented from the key's format or its own algorithm.
        for (String type : List.of("private-key", "public-key")) {
            assertThat(rcm(key(document, type)).has("securedBy")).isFalse();
        }
        assertReferencesResolve(document);
    }

    @Test
    void writesTheMechanismOnlyWhenTheCallerSuppliesOne() throws Exception {
        // Two keys in the same scheme, only one with a stated mechanism.
        PrivateKey without = new PrivateKey(KEY_LOCATION, "PKCS#8", null, new SecuredBy(pbes2()));
        PrivateKey with =
                new PrivateKey(KEY_LOCATION, "PKCS#8", null, new SecuredBy(pbes2(), "Software"));
        JsonNode document = document(without, with);

        // The mechanism is copied verbatim, never defaulted.
        JsonNode withoutSecuredBy = rcm(component(document, without)).required("securedBy");
        JsonNode withSecuredBy = rcm(component(document, with)).required("securedBy");
        assertThat(withoutSecuredBy.has("mechanism")).isFalse();
        assertThat(withSecuredBy.required("mechanism").asText()).isEqualTo("Software");

        // Both refer to the one scheme component that the identical schemes merge into.
        String scheme = named(document, PBES2_NAME).required("bom-ref").asText();
        assertThat(withoutSecuredBy.required("algorithmRef").asText()).isEqualTo(scheme);
        assertThat(withSecuredBy.required("algorithmRef").asText()).isEqualTo(scheme);
        assertReferencesResolve(document);
    }

    @Test
    void copiesAndRecastsReportTheSameProtection() throws Exception {
        // A copy and a recast to another key kind must both keep the protecting scheme.
        PrivateKey key =
                new PrivateKey(KEY_LOCATION, "PKCS#8", null, new SecuredBy(pbes2(), "Software"));
        SecretKey recast = new SecretKey(key);
        JsonNode document = document(key.deepCopy(), recast);

        // The copy merges into the original's component; the recast has its own.
        String scheme = named(document, PBES2_NAME).required("bom-ref").asText();
        for (Key input : List.of(key, recast)) {
            JsonNode securedBy = rcm(component(document, input)).required("securedBy");
            assertThat(securedBy.required("algorithmRef").asText()).isEqualTo(scheme);
            assertThat(securedBy.required("mechanism").asText()).isEqualTo("Software");
        }
        assertReferencesResolve(document);
    }

    @Test
    void addingTheSameKeyTwiceProducesOneDependencyOnTheScheme() throws Exception {
        // The original and its copy describe the same key and its one envelope.
        PrivateKey key =
                new PrivateKey(
                        KEY_LOCATION,
                        "PKCS#8",
                        new RSA(2048, KEY_LOCATION),
                        new SecuredBy(pbes2()));
        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(key));
        output.add(List.of(key.deepCopy()));
        JsonNode document = serialize(output);

        // The key has one entry in the graph, listing each algorithm once.
        JsonNode emittedKey = key(document, "private-key");
        String scheme = named(document, PBES2_NAME).required("bom-ref").asText();
        List<JsonNode> entries = dependencies(document, emittedKey);
        assertThat(entries).hasSize(1);
        assertThat(dependsOn(document, emittedKey))
                .containsOnlyOnce(scheme)
                .containsExactlyInAnyOrder(
                        scheme, named(document, "RSA-2048").required("bom-ref").asText());
        assertThat(rcm(emittedKey).at("/securedBy/algorithmRef").asText()).isEqualTo(scheme);
        assertReferencesResolve(document);
    }

    @Test
    void omitsSecuredByWhenItsAlgorithmWasRemoved() throws Exception {
        // A mechanism without an algorithm would describe protection by nothing.
        PrivateKey key =
                new PrivateKey(KEY_LOCATION, "PKCS#8", null, new SecuredBy(pbes2(), "Software"));
        key.getSecuredBy().orElseThrow().removeChildOfType(PasswordBasedEncryption.class);
        JsonNode document = document(key);

        // Nothing is reported or referenced for the missing algorithm.
        assertThat(rcm(key(document, "private-key")).has("securedBy")).isFalse();
        assertThat(document.required("components").size()).isEqualTo(1);
        assertReferencesResolve(document);
    }

    private static Algorithm pbes2() {
        return new Pkcs8PbeMapper()
                .parse(
                        PBES2_OID,
                        "1.2.840.113549.1.5.12",
                        "1.2.840.113549.2.9",
                        "2.16.840.1.101.3.4.1.42",
                        KEY_LOCATION)
                .orElseThrow();
    }

    private static PrivateKey pkcs12Key(String path, String oid) {
        DetectionLocation location = new DetectionLocation(path);
        Algorithm scheme = new Pkcs8PbeMapper().parse(oid, location).orElseThrow();
        return new PrivateKey(location, "PKCS#8", null, new SecuredBy(scheme));
    }

    private void assertPkcs12Protection(
            JsonNode document, PrivateKey key, String cipherName, String oid) {
        JsonNode scheme = named(document, "PKCS12-" + cipherName + "-SHA-1");
        assertThat(rcm(component(document, key)).at("/securedBy/algorithmRef").asText())
                .isEqualTo(scheme.required("bom-ref").asText());
        assertThat(scheme.at("/cryptoProperties/oid").asText()).isEqualTo(oid);
        assertThat(dependsOn(document, scheme))
                .containsExactlyInAnyOrder(
                        named(document, cipherName).required("bom-ref").asText(),
                        named(document, "SHA-1").required("bom-ref").asText());
    }

    private static PrivateKey openPgpKey(
            String path, int usage, int cipherId, int aeadId, Specifier s2k) {
        DetectionLocation location = new DetectionLocation(path);
        SecuredBy protection =
                new OpenPgpCipherMapper()
                        .parseProtection(usage, cipherId, aeadId, s2k, location)
                        .orElseThrow();
        return new PrivateKey(location, "OpenPGP", new Ed25519(location), protection);
    }

    private void assertOpenPgpProtection(
            JsonNode document, PrivateKey key, String cipherName, JsonNode kdf) {
        JsonNode emittedKey = component(document, key);
        JsonNode material = rcm(emittedKey);
        String keyAlgorithmRef = named(document, "Ed25519").required("bom-ref").asText();
        JsonNode cipher = named(document, cipherName);
        String cipherRef = cipher.required("bom-ref").asText();
        assertThat(material.required("algorithmRef").asText()).isEqualTo(keyAlgorithmRef);
        assertThat(material.at("/securedBy/algorithmRef").asText()).isEqualTo(cipherRef);
        assertThat(dependsOn(document, cipher)).isEmpty();
        if (kdf == null) {
            assertThat(dependsOn(document, emittedKey))
                    .containsExactlyInAnyOrder(keyAlgorithmRef, cipherRef);
        } else {
            assertThat(kdf.at("/cryptoProperties/algorithmProperties/primitive").asText())
                    .isEqualTo("kdf");
            assertThat(dependsOn(document, emittedKey))
                    .containsExactlyInAnyOrder(
                            keyAlgorithmRef, cipherRef, kdf.required("bom-ref").asText());
        }
    }

    private static PrivateKey openSshKey(BCryptPBKDF kdf, Algorithm cipher) {
        DetectionLocation location = kdf.getDetectionContext();
        return new PrivateKey(
                location, "OpenSSH", new Ed25519(location), SecuredBy.withKdf(cipher, kdf));
    }

    private void assertOpenSshProtection(
            Version version,
            JsonNode document,
            PrivateKey key,
            JsonNode cipher,
            String kdfName,
            String rounds) {
        JsonNode emittedKey = component(document, key);
        JsonNode material = rcm(emittedKey);
        JsonNode ed25519 = named(document, "Ed25519");
        JsonNode kdf = named(document, kdfName);
        String keyAlgorithmRef = ed25519.required("bom-ref").asText();
        String cipherRef = cipher.required("bom-ref").asText();
        String kdfRef = kdf.required("bom-ref").asText();
        assertThat(material.required("algorithmRef").asText()).isEqualTo(keyAlgorithmRef);
        assertThat(material.at("/securedBy/algorithmRef").asText()).isEqualTo(cipherRef);
        assertThat(dependsOn(document, emittedKey))
                .containsExactlyInAnyOrder(keyAlgorithmRef, cipherRef, kdfRef);
        assertThat(dependsOn(document, cipher)).doesNotContain(kdfRef);

        JsonNode properties = kdf.at("/cryptoProperties/algorithmProperties");
        assertThat(properties.required("primitive").asText()).isEqualTo("kdf");
        // The registry's bcrypt password hash is distinct from OpenSSH's bcrypt_pbkdf.
        assertThat(properties.has("algorithmFamily")).isFalse();
        if (rounds == null) {
            assertThat(properties.has("parameterSetIdentifier")).isFalse();
        } else {
            assertThat(properties.required("parameterSetIdentifier").asText()).isEqualTo(rounds);
        }

        if (version == Version.VERSION_16) {
            assertThat(material.has("relatedCryptographicAssets")).isFalse();
            return;
        }
        // Only Ed25519 identifies the key. The cipher and KDF protect its stored representation.
        assertThat(material.required("relatedCryptographicAssets").elements())
                .toIterable()
                .containsExactly(
                        json.createObjectNode()
                                .put("type", "algorithm")
                                .put("ref", keyAlgorithmRef));
        JsonNode algorithm = ed25519.at("/cryptoProperties/algorithmProperties");
        assertThat(algorithm.required("algorithmFamily").asText()).isEqualTo("EdDSA");
        assertThat(algorithm.required("ellipticCurve").asText()).isEqualTo("other/Ed25519");
    }

    private JsonNode document(INode... nodes) throws Exception {
        return document(CBOMOptions.DEFAULT.specVersion(), nodes);
    }

    private JsonNode document(Version version, INode... nodes) throws Exception {
        CBOMOptions options = CBOMOptions.builder().specVersion(version).build();
        CBOMOutputFile output =
                new CBOMOutputFileFactory(options).createOutputFormat(List.of(nodes));
        JsonNode document = serialize(output);
        assertThat(document.required("specVersion").asText()).isEqualTo(version.getVersionString());
        return document;
    }

    private JsonNode serialize(CBOMOutputFile output) throws Exception {
        // Validate the actual serialized report rather than only its Java model.
        Version version = output.getOptions().specVersion();
        String serialized = BomGeneratorFactory.createJson(version, output.getBom()).toJsonString();
        assertThat(new JsonParser().validate(serialized, version)).isEmpty();
        return json.readTree(serialized);
    }

    private Stream<JsonNode> components(JsonNode document) {
        return StreamSupport.stream(document.required("components").spliterator(), false);
    }

    private JsonNode named(JsonNode document, String name) {
        return components(document)
                .filter(component -> name.equals(component.path("name").asText()))
                .reduce((first, second) -> {
                    throw new AssertionError("More than one component named " + name);
                })
                .orElseThrow(() -> new AssertionError("No component named " + name));
    }

    private JsonNode key(JsonNode document, String type) {
        return components(document)
                .filter(component -> type.equals(rcm(component).path("type").asText()))
                .reduce((first, second) -> {
                    throw new AssertionError("More than one " + type);
                })
                .orElseThrow(() -> new AssertionError("No " + type));
    }

    private JsonNode component(JsonNode document, Key key) {
        return components(document)
                .filter(component ->
                        key.getUuid().toString().equals(component.path("bom-ref").asText()))
                .findFirst()
                .orElseThrow();
    }

    private static JsonNode rcm(JsonNode component) {
        return component.at("/cryptoProperties/relatedCryptoMaterialProperties");
    }

    private JsonNode protectionCipher(JsonNode document, Key key) {
        // These keys depend only on their protection cipher.
        final JsonNode emitted = component(document, key);
        final String ref = rcm(emitted).required("securedBy").required("algorithmRef").asText();
        assertThat(dependsOn(document, emitted)).containsExactly(ref);

        // Several variants can have the same component name.
        return components(document)
                .filter(c -> ref.equals(c.required("bom-ref").asText()))
                .findFirst()
                .orElseThrow();
    }

    private List<JsonNode> dependencies(JsonNode document, JsonNode component) {
        return StreamSupport.stream(document.path("dependencies").spliterator(), false)
                .filter(dependency -> dependency.path("ref").equals(component.required("bom-ref")))
                .toList();
    }

    private List<String> dependsOn(JsonNode document, JsonNode component) {
        return dependencies(document, component).stream()
                .flatMap(dependency ->
                        StreamSupport.stream(dependency.path("dependsOn").spliterator(), false))
                .map(JsonNode::asText)
                .toList();
    }

    private void assertReferencesResolve(JsonNode document) {
        // Every key relationship and dependency names an emitted component.
        Set<String> refs = new HashSet<>();
        components(document).forEach(component -> refs.add(component.required("bom-ref").asText()));
        assertThat(refs).hasSize(document.required("components").size());
        components(document)
                .forEach(component -> {
                    JsonNode properties = rcm(component);
                    for (String pointer : List.of("/algorithmRef", "/securedBy/algorithmRef")) {
                        JsonNode ref = properties.at(pointer);
                        if (!ref.isMissingNode()) {
                            assertThat(refs).contains(ref.asText());
                        }
                    }
                    for (JsonNode link : properties.path("relatedCryptographicAssets")) {
                        assertThat(refs).contains(link.required("ref").asText());
                    }
                });
        for (JsonNode dependency : document.path("dependencies")) {
            assertThat(refs).contains(dependency.required("ref").asText());
            for (JsonNode target : dependency.path("dependsOn")) {
                assertThat(refs).contains(target.asText());
            }
        }
    }
}
