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
package com.ibm.mapper.model.material;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.jupiter.api.Test;

class CryptographyMaterialTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("signed/doc.p7s");

    @Test
    void distinguishesConcreteMaterialKindsFromTheirAlgorithmKinds() {
        var ecdsa = new ECDSA(LOCATION);
        var signature = SignatureMaterial.builder(LOCATION).algorithm(ecdsa).build();
        var digest = DigestMaterial.builder(LOCATION).algorithm(new SHA2(512, LOCATION)).build();
        var token = TokenMaterial.builder(LOCATION).build();

        assertThat(signature.is(SignatureMaterial.class)).isTrue();
        assertThat(signature.is(AbstractCryptographyMaterial.class)).isFalse();
        assertThat(signature.is(Signature.class)).isFalse();
        assertThat(signature.hasChildOfType(Signature.class)).containsSame(ecdsa);
        assertThat(digest.is(DigestMaterial.class)).isTrue();
        assertThat(digest.is(MessageDigest.class)).isFalse();
        assertThat(digest.hasChildOfType(MessageDigest.class)).isPresent();
        assertThat(token.is(TokenMaterial.class)).isTrue();
        assertThat(token.hasChildren()).isFalse();

        var pss = new RSAssaPSS(LOCATION);
        signature.put(pss);
        assertThat(signature.getAlgorithm()).containsSame(pss);
        assertThat(signature.hasChildOfType(Signature.class)).isEmpty();
        assertThat(signature.hasChildOfType(ProbabilisticSignatureScheme.class)).containsSame(pss);
        signature.removeChildOfType(ProbabilisticSignatureScheme.class);
        assertThat(signature.getAlgorithm()).isEmpty();
    }

    @Test
    void namesEachMaterialAsItsComponent() {
        var signature = SignatureMaterial.builder(LOCATION).build();
        var digest = DigestMaterial.builder(LOCATION).identity("doc").build();

        assertThat(signature.asString()).isEqualTo("signature@" + signature.getUuid());
        assertThat(digest.asString()).isEqualTo("digest@id:doc");
        assertThat(TokenMaterial.builder(LOCATION).identity("doc").build().asString())
                .isEqualTo("token@id:doc");
        assertThat(digest.deepCopy().asString()).isEqualTo("digest@id:doc");
    }

    @Test
    void copiesChildrenButKeepsReferenceTargetsOutsideTheTree() {
        var signature =
                SignatureMaterial.builder(LOCATION)
                        .identity("doc")
                        .format("CMS")
                        .algorithm(new ECDSA(LOCATION))
                        .build();
        var token = TokenMaterial.builder(LOCATION).build();
        signature.addProperty("example:signer", "issuer");
        signature.addTimestamp(token);
        token.addSignature(signature);

        // The copy keeps the occurrence and its facts, and refers to the same targets.
        var copy = signature.deepCopy();
        assertThat(copy).isEqualTo(signature).isNotSameAs(signature);
        assertThat(copy.getUuid()).isEqualTo(signature.getUuid());
        assertThat(copy.getKind()).isEqualTo(SignatureMaterial.class);
        assertThat(copy.getIdentity()).contains("doc");
        assertThat(copy.getFormat()).contains("CMS");
        assertThat(copy.getDetectionContext()).isEqualTo(LOCATION);
        assertThat(copy.getAlgorithm().orElseThrow())
                .isNotSameAs(signature.getAlgorithm().orElseThrow());
        assertThat(copy.getProperties()).isEqualTo(signature.getProperties());
        assertThat(copy.hasChildOfType(TokenMaterial.class)).isEmpty();
        assertThat(copy.getTimestamps()).singleElement().isSameAs(token);
        assertThat(copy.getSigners()).isEmpty();
        assertThat(copy.getDigests()).isEmpty();
        assertThat(token.deepCopy().getSignatures()).singleElement().isSameAs(signature);

        // Changing the copy leaves the original alone.
        copy.addTimestamp(TokenMaterial.builder(LOCATION).build());
        copy.addProperty("example:serial", "01");
        copy.removeChildOfType(Signature.class);
        assertThat(signature.getTimestamps()).hasSize(1);
        assertThat(signature.getProperties()).hasSize(1);
        assertThat(signature.getAlgorithm()).isPresent();

        // Changing the original leaves an earlier copy alone, and callers cannot edit either.
        var snapshot = signature.deepCopy();
        signature.addDigest(DigestMaterial.builder(LOCATION).build());
        signature.addProperty("example:serial", "02");
        assertThat(snapshot.getDigests()).isEmpty();
        assertThat(snapshot.getProperties()).hasSize(1);
        assertThatThrownBy(() -> snapshot.getTimestamps().clear())
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> snapshot.getProperties().clear())
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> snapshot.getChildren().clear())
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void keepsEachKindOfReferenceInTheOrderAdded() {
        var signature = SignatureMaterial.builder(LOCATION).build();
        var certificate = Certificate.builder(LOCATION).build();
        var key = new PublicKey(LOCATION, "DER");
        var first = TokenMaterial.builder(LOCATION).build();
        var second = TokenMaterial.builder(LOCATION).build();
        signature.addSigner(certificate);
        signature.addSigner(key);
        signature.addTimestamp(first);
        signature.addTimestamp(second);
        signature.addTimestamp(first);

        // Several targets of one kind coexist, and repeats are kept for the writer to merge.
        assertThat(signature.getSigners()).containsExactly(certificate, key);
        assertThat(signature.getTimestamps()).containsExactly(first, second, first);
        assertThat(signature.getDigests()).isEmpty();

        var token = TokenMaterial.builder(LOCATION).build();
        var imprint = DigestMaterial.builder(LOCATION).build();
        token.addMessageImprint(imprint);
        token.addSignature(signature);
        assertThat(token.getMessageImprints()).containsExactly(imprint);
        assertThat(token.getSignatures()).containsExactly(signature);
    }

    @Test
    void comparesOccurrencesAndTreatsBlankValuesAsAbsent() {
        var builder = DigestMaterial.builder(LOCATION).size(512).identity("content");
        var digest = builder.build();
        assertThat(builder.build()).isNotEqualTo(digest);
        assertThat(digest.deepCopy().getSize()).contains(512);
        var anonymous = builder.identity(" ").format(" ").size(null).build();
        assertThat(anonymous.getIdentity()).isEmpty();
        assertThat(anonymous.getSize()).isEmpty();
        assertThat(anonymous.getFormat()).isEmpty();
        assertThat(anonymous.getAlgorithm()).isEmpty();
    }

    @Test
    void givesEachBuiltMaterialItsOwnAlgorithm() {
        var sha512 = new SHA2(512, LOCATION);
        var builder = DigestMaterial.builder(LOCATION).algorithm(sha512);

        var first = builder.build();
        var second = builder.build();
        var third = builder.build();
        assertThat(first.getAlgorithm()).containsSame(sha512);
        assertThat(second.getAlgorithm().orElseThrow())
                .isNotSameAs(sha512)
                .isEqualTo(sha512)
                .isNotSameAs(third.getAlgorithm().orElseThrow());
    }

    @Test
    void acceptsAnyKindOfSignatureAlgorithm() {
        var rsa = new RSA(Signature.class, LOCATION);
        assertThat(SignatureMaterial.builder(LOCATION).algorithm(rsa).build().getAlgorithm())
                .containsSame(rsa);
        assertThat(
                        SignatureMaterial.builder(LOCATION)
                                .algorithm(new RSAssaPSS(LOCATION))
                                .build()
                                .hasChildOfType(ProbabilisticSignatureScheme.class))
                .isPresent();
    }

    @Test
    void rejectsInvalidSizesAlgorithmsAndOtherChildren() {
        // RSA implements Signature even when it represents public-key encryption.
        assertThatThrownBy(() -> SignatureMaterial.builder(LOCATION).algorithm(new RSA(LOCATION)))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("PublicKeyEncryption");
        assertThatThrownBy(() -> DigestMaterial.builder(LOCATION).algorithm(new ECDSA(LOCATION)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DigestMaterial.builder(LOCATION).size(0))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DigestMaterial.builder(LOCATION).size(-1))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DigestMaterial.builder(LOCATION).build().put(new ECDSA(LOCATION)))
                .isInstanceOf(IllegalArgumentException.class);

        // The writer would drop any other child, so the model rejects it.
        var signature = SignatureMaterial.builder(LOCATION).build();
        assertThatThrownBy(() -> signature.put(new KeyLength(256, LOCATION)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> signature.put(new SaltLength(128, LOCATION)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> signature.put(new Credential("Password", "config", 1)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(signature.hasChildren()).isFalse();

        // A token has no algorithm, and references are never children.
        var token = TokenMaterial.builder(LOCATION).build();
        assertThatThrownBy(() -> token.put(new SHA2(256, LOCATION)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> token.put(SignatureMaterial.builder(LOCATION).build()))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
