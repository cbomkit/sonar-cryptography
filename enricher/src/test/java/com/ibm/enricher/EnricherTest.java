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
package com.ibm.enricher;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.mapper.pkcs.Pkcs8PbeMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.EnrichmentHints;
import com.ibm.mapper.model.EnrichmentHints.DefaultRequested;
import com.ibm.mapper.model.EnrichmentHints.EncodedKeyLength;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Identifier;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.BCryptPBKDF;
import com.ibm.mapper.model.algorithms.DH;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.HKDF;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.StitchedCipher;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.algorithms.X448;
import com.ibm.mapper.model.collections.AssetCollection;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.XTS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class EnricherTest {
    @Test
    void appliesLibraryEnrichmentBeforeSharedEnrichment() {
        // Register a rule that changes the key length used to derive the OID.
        final IEnricher changeKeyLength =
                node -> {
                    if (node instanceof AES aes) {
                        aes.put(new KeyLength(256, aes.getDetectionContext()));
                    }
                    return node;
                };
        final Enricher enricher = new Enricher();
        final DetectionLocation location = location("TestLibrary");
        final AES aes = new AES(128, new CBC(location), location);

        // Select the rule by identifier and derive the OID from the enriched length.
        final INode enriched =
                enricher.enrich(
                                Optional.of("TestLibrary"),
                                List.of(aes),
                                Map.of("TestLibrary", List.of(changeKeyLength)))
                        .getFirst();
        assertThat(enriched.asString()).isEqualTo("AES-256-CBC");
        assertThat(enriched.hasChildOfType(Oid.class).orElseThrow().asString())
                .isEqualTo("2.16.840.1.101.3.4.1.42");
    }

    @Test
    void selectsLibrariesForChildrenAndCollectionMembers() {
        // Put findings from two libraries in one tree with a collection that has no location.
        final DetectionLocation registeredLocation = location("TestLibrary");
        final DetectionLocation otherLocation = location("OtherLibrary");
        final AES root = new AES(registeredLocation);
        final KeyLength otherLibraryChild = new KeyLength(192, otherLocation);
        final AES registeredMember = new AES(registeredLocation);
        final AES otherMember = new AES(otherLocation);
        final AssetCollection collection =
                new AssetCollection(List.of(registeredMember, otherMember));
        root.put(otherLibraryChild);
        root.put(collection);

        // Record which nodes are dispatched to the registered library.
        final List<INode> matched = new ArrayList<>();
        final IEnricher recordMatch =
                node -> {
                    matched.add(node);
                    return node;
                };
        final Enricher enricher = new Enricher();
        enricher.enrich(
                Optional.of("OtherLibrary"),
                List.of(root),
                Map.of("TestLibrary", List.of(recordMatch)));

        // The collection inherits the parent's library. Located children use their own.
        assertThat(matched)
                .anyMatch(node -> node == root)
                .anyMatch(node -> node == collection)
                .anyMatch(node -> node == registeredMember)
                .noneMatch(node -> node == otherLibraryChild || node == otherMember);
    }

    @Test
    void leavesOtherLibrariesXtsKeyLengthsIntact() {
        // Supply a finding whose library already reports the AES key length.
        final DetectionLocation location = location("OtherLibrary");
        final AES aes = new AES(256, new XTS(location), location);

        // The finding's own library controls dispatch even under a PyCA root.
        final INode enriched =
                new Enricher().enrich(Optional.of("cryptography"), List.of(aes)).getFirst();
        assertThat(enriched.asString()).isEqualTo("AES-256-XTS");
        assertThat(aes.getKeyLength().orElseThrow().getOrigin()).isEqualTo(NodeOrigin.DETECTED);
    }

    @ParameterizedTest
    @CsvSource({"256, 128, 1.3.111.2.1619.0.1.1", "512, 256, 1.3.111.2.1619.0.1.2"})
    void normalizesPycaXtsKeyLengthOnce(int combinedBits, int aesBits, String oid) {
        // Feed PyCA's detected combined key length through the registered library rule.
        final DetectionLocation location = location("cryptography");
        final Enricher enricher = new Enricher();
        final AES aes = new AES(combinedBits, new XTS(location), location);
        final List<INode> enriched = enricher.enrich(location.libraryIfAny(), List.of(aes));
        assertThat(aes.getKeyLength().map(KeyLength::getValue)).contains(aesBits);

        // A second pass preserves both the normalized length and the variant OID.
        enricher.enrich(location.libraryIfAny(), enriched);
        assertThat(aes.getKeyLength().map(KeyLength::getValue)).contains(aesBits);
        assertThat(aes.hasChildOfType(Oid.class).map(INode::asString)).contains(oid);
    }

    @Test
    void distinguishesEncodedTripleDesKeysFromExplicitBitCounts() {
        final DetectionLocation jca = location("jdk");
        final DetectionLocation spec = new DetectionLocation("Legacy.java", 8);
        final SecretKey encoded = new SecretKey(new TripleDES(jca));
        final KeyLength length = new KeyLength(192, spec);
        EnrichmentHints.add(length, new EncodedKeyLength());
        encoded.put(length);
        final SecretKey explicit = new SecretKey(new TripleDES(jca));
        explicit.put(new KeyLength(192, jca));
        final Enricher enricher = new Enricher();

        final List<INode> keys = enricher.enrich(jca.libraryIfAny(), List.of(encoded, explicit));
        final KeyLength normalized = (KeyLength) keys.getFirst().getChildren().get(KeyLength.class);
        assertThat(normalized.getValue()).isEqualTo(168);
        assertThat(normalized.getOrigin()).isEqualTo(NodeOrigin.ENRICHED);
        assertThat(normalized.getDetectionContext()).isEqualTo(spec);
        assertThat(keys.getLast().hasChildOfType(KeyLength.class).map(INode::asString))
                .contains("192");
    }

    @Test
    void appliesJwsIdentifiersOnlyToNimbusSignatures() {
        final DetectionLocation nimbus = location("nimbus-jose-jwt");
        final ECDSA signed = new ECDSA(nimbus);
        final ECDSA otherLibrary = new ECDSA(location("jdk"));
        final Identifier header = new Identifier("ES256", nimbus);
        signed.put(header);
        otherLibrary.put(header);

        new Enricher().enrich(nimbus.libraryIfAny(), List.of(signed, otherLibrary));

        assertThat(signed.asString()).isEqualTo("ECDSA-secp256r1-SHA-256");
        assertThat(signed.hasChildOfType(Oid.class).map(INode::asString))
                .contains("1.2.840.10045.4.3.2");
        assertThat(signed.hasChildOfType(Identifier.class)).isEmpty();
        assertThat(otherLibrary.asString()).isEqualTo("ECDSA");
        assertThat(otherLibrary.hasChildOfType(Identifier.class)).contains(header);
    }

    @Test
    void onlyDefaultsHmacForPyCryptodomeCallsThatRequestIt() {
        final DetectionLocation location = location("pycryptodome");
        final HMAC omitted = new HMAC(location);
        final HMAC unknown = new HMAC(location);
        final HMAC otherParameter = new HMAC(location);
        final HMAC otherLibrary = new HMAC(location("cryptography"));
        final HMAC resolved = new HMAC(location);
        for (HMAC hmac : List.of(omitted, otherLibrary, resolved)) {
            EnrichmentHints.add(hmac, new DefaultRequested(MessageDigest.class));
        }
        EnrichmentHints.add(otherParameter, new DefaultRequested(KeyLength.class));
        resolved.put(new SHA2(256, location));
        final Enricher enricher = new Enricher();

        final List<INode> enriched =
                enricher.enrich(
                        location.libraryIfAny(),
                        List.of(omitted, unknown, otherParameter, otherLibrary, resolved));

        assertThat(omitted.asString()).isEqualTo("HMAC-MD5");
        assertThat(omitted.hasChildOfType(MessageDigest.class).map(INode::getOrigin))
                .contains(NodeOrigin.DEFAULT);
        assertThat(unknown.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(otherParameter.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(otherLibrary.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(resolved.asString()).isEqualTo("HMAC-SHA-256");
        assertThat(enriched)
                .allSatisfy(
                        node -> assertThat(node.hasChildOfType(EnrichmentHints.class)).isEmpty());
    }

    @Test
    void specializesNestedPyCryptodomeAgreementAtTheCallSite() {
        final DetectionLocation call = location("pycryptodome");
        final DetectionLocation keys = new DetectionLocation("keys.py", 10);
        final PrivateKey privateKey = new PrivateKey(new X25519(keys));
        final PublicKey publicKey = new PublicKey(new X25519(keys));
        final KeyGeneration generation = new KeyGeneration(call);
        final ECDH agreement = new ECDH(call);
        agreement.put(privateKey);
        agreement.put(publicKey);
        agreement.put(generation);
        final HKDF parent = new HKDF(location("cryptography"));
        parent.put(agreement);

        new Enricher().enrich(parent.getLibrary(), List.of(parent));

        final INode enriched = parent.hasChildOfType(KeyAgreement.class).orElseThrow();
        assertThat(enriched).isInstanceOf(X25519.class);
        assertThat(((X25519) enriched).getDetectionContext()).isSameAs(call);
        assertThat(enriched.hasChildOfType(Oid.class).map(INode::asString)).contains("1.3.101.110");
        assertThat(enriched.hasChildOfType(EllipticCurve.class).map(INode::asString))
                .contains("Curve25519");
        assertThat(enriched.getChildren().get(PrivateKey.class)).isSameAs(privateKey);
        assertThat(enriched.getChildren().get(PublicKey.class)).isSameAs(publicKey);
        assertThat(enriched.getChildren().get(KeyGeneration.class)).isSameAs(generation);
    }

    @Test
    void keepsEcdhUnlessBothKeysAgreeAndTheCallIsFromPyCryptodome() {
        final DetectionLocation call = location("pycryptodome");
        final ECDH missingPublic = new ECDH(call);
        missingPublic.put(new PrivateKey(new X25519(call)));
        final ECDH missingPrivate = new ECDH(call);
        missingPrivate.put(new PublicKey(new X448(call)));
        final ECDH mismatched = new ECDH(call);
        mismatched.put(new PrivateKey(new X25519(call)));
        mismatched.put(new PublicKey(new X448(call)));
        final ECDH otherLibrary = new ECDH(location("jdk"));
        otherLibrary.put(new PrivateKey(new X448(call)));
        otherLibrary.put(new PublicKey(new X448(call)));

        final List<INode> enriched =
                new Enricher()
                        .enrich(
                                call.libraryIfAny(),
                                List.of(missingPublic, missingPrivate, mismatched, otherLibrary));

        assertThat(enriched)
                .hasSize(4)
                .allSatisfy(node -> {
                    assertThat(node).isInstanceOf(ECDH.class);
                    assertThat(node.hasChildOfType(Oid.class).map(INode::asString))
                            .contains("1.3.132.1.12");
                    assertThat(node.hasChildOfType(EllipticCurve.class)).isEmpty();
                });
    }

    @Test
    void leavesUnknownJcaKeyLengthsUnset() {
        // Supply JCA findings without any key length evidence.
        final DetectionLocation location = location("jdk");
        final AES aes = new AES(new CBC(location), location);
        final Enricher enricher = new Enricher();

        // Verify that shared AES enrichment still emits the base OID.
        final List<INode> enriched =
                enricher.enrich(
                        Optional.of("jdk"),
                        List.of(aes, new RSA(location), new DH(location), new DSA(location)));
        assertThat(enriched)
                .allSatisfy(node -> assertThat(node.hasChildOfType(KeyLength.class)).isEmpty());
        assertThat(enriched.getFirst().asString()).isEqualTo("AES-CBC");
        assertThat(enriched.getFirst().hasChildOfType(Oid.class).orElseThrow().asString())
                .isEqualTo("2.16.840.1.101.3.4.1");
    }

    @Test
    void leavesAKeyProtectedByABlockCipherPrivateAndEnrichesTheCipher() {
        // A legacy PEM key with a DEK-Info header is protected by a bare AES-256-CBC.
        final DetectionLocation location = location("jdk");
        final AES cipher = new AES(256, new CBC(location), location);
        final PrivateKey key =
                new PrivateKey(location, "PEM", new RSA(location), new SecuredBy(cipher));

        // The protecting cipher must not make the key a secret key of that cipher.
        final INode enriched = new Enricher().enrich(Optional.of("jdk"), List.of(key)).getFirst();
        assertThat(enriched).isInstanceOf(PrivateKey.class);
        assertThat(enriched.hasChildOfType(BlockCipher.class)).isEmpty();
        assertThat(enriched.hasChildOfType(PublicKeyEncryption.class)).isPresent();

        // Enrichment still reaches the wrapped cipher.
        final Algorithm protecting =
                ((PrivateKey) enriched).getSecuredBy().orElseThrow().getAlgorithm().orElseThrow();
        assertThat(protecting.hasChildOfType(Oid.class).map(INode::asString))
                .contains("2.16.840.1.101.3.4.1.42");
    }

    @Test
    void retainsThePbes2CipherNameAndExplicitPrfIdentifierAcrossEnrichment() {
        final DetectionLocation location = new DetectionLocation("keys/pbes2.pem");
        final String hmacSha512_256 = "1.2.840.113549.2.13";
        final Algorithm scheme =
                new Pkcs8PbeMapper()
                        .parse(
                                "1.2.840.113549.1.5.13",
                                "1.2.840.113549.1.5.12",
                                hmacSha512_256,
                                "2.16.840.1.101.3.4.1.46",
                                location)
                        .orElseThrow();

        final INode enriched = new Enricher().enrich(Optional.empty(), List.of(scheme)).getFirst();
        assertThat(enriched.hasChildOfType(AuthenticatedEncryption.class)).isPresent();
        assertThat(enriched.asString()).isEqualTo("PBES2-AES-256-GCM");
        final INode kdf =
                enriched.hasChildOfType(PasswordBasedKeyDerivationFunction.class).orElseThrow();
        assertThat(kdf.asString()).isEqualTo("PBKDF2-HMAC-SHA-512/256");
        final INode prf = kdf.hasChildOfType(Mac.class).orElseThrow();
        assertThat(prf.hasChildOfType(Oid.class).map(INode::asString)).contains(hmacSha512_256);
    }

    @Test
    void replacesAProtectingCipherWhoseKindChangesDuringEnrichment() {
        // An OpenSSH container encrypted with aes256-gcm@openssh.com.
        final DetectionLocation location = location("jdk");
        final AES cipher = new AES(256, new GCM(location), location);
        final BCryptPBKDF kdf = new BCryptPBKDF(16, location);
        final PrivateKey key =
                new PrivateKey(location, "OpenSSH", null, SecuredBy.withKdf(cipher, kdf));

        // AES-GCM changes kind without displacing the separately reported KDF.
        new Enricher().enrich(Optional.of("jdk"), List.of(key));
        final SecuredBy securedBy = key.getSecuredBy().orElseThrow();
        assertThat(securedBy.hasChildOfType(BlockCipher.class)).isEmpty();
        assertThat(securedBy.getAlgorithm())
                .hasValueSatisfying(algorithm -> {
                    assertThat(algorithm.getKind()).isEqualTo(AuthenticatedEncryption.class);
                    assertThat(algorithm.asString()).isEqualTo("AES-256-GCM");
                });
        assertThat(securedBy.getKdf()).containsSame(kdf);
        assertThat(key.hasChildOfType(AuthenticatedEncryption.class)).isEmpty();
    }

    /**
     * A stitched cipher stays authenticated encryption under its own name, while the cipher it
     * pairs with an HMAC is enriched as a cipher of its own, here AES-128-CBC with its OID. A copy
     * is enriched the same.
     */
    @Test
    void enrichesTheCipherOfAStitchedCipher() {
        final DetectionLocation location = location("openssl");
        final StitchedCipher stitched =
                new StitchedCipher(
                        new AES(128, new CBC(location), location), new HMAC(new SHA(location)));
        final Enricher enricher = new Enricher();

        for (INode node : List.of(stitched.deepCopy(), stitched)) {
            final INode enriched =
                    enricher.enrich(Optional.of("openssl"), List.of(node)).getFirst();
            assertThat(enriched).isInstanceOf(StitchedCipher.class);
            assertThat(enriched.getKind()).isEqualTo(AuthenticatedEncryption.class);
            assertThat(enriched.asString()).isEqualTo("AES-128-CBC-HMAC-SHA1");
            assertThat(enriched.hasChildOfType(BlockCipher.class))
                    .flatMap(cipher -> cipher.hasChildOfType(Oid.class))
                    .map(INode::asString)
                    .contains("2.16.840.1.101.3.4.1.2");
            assertThat(enriched.hasChildOfType(Mac.class).map(INode::asString))
                    .contains("HMAC-SHA-1");
        }
    }

    private DetectionLocation location(String library) {
        return new DetectionLocation("testfile", 1, 1, List.of("test"), library);
    }
}
