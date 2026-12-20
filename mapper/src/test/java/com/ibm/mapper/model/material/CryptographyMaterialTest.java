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

import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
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
        assertThat(copy.getReferences().getFirst().target()).isSameAs(token);
        assertThat(token.deepCopy().getReferences().getFirst().target()).isSameAs(signature);
        copy.addTimestamp(TokenMaterial.builder(LOCATION).build());
        copy.addProperty("example:serial", "01");
        copy.removeChildOfType(Signature.class);
        assertThat(signature.getReferences()).hasSize(1);
        assertThat(signature.getProperties()).hasSize(1);
        assertThat(signature.getAlgorithm()).isPresent();
    }

    @Test
    void groupsByIdentityOnlyInTheReport() {
        var builder = DigestMaterial.builder(LOCATION).size(512).identity("content");
        var digest = builder.build();
        assertThat(builder.build()).isNotEqualTo(digest);
        assertThat(digest.deepCopy().getSize()).contains(512);
        var anonymous = builder.identity(" ").size(null).build();
        assertThat(anonymous.getIdentity()).isEmpty();
        assertThat(anonymous.getSize()).isEmpty();
        assertThat(anonymous.getFormat()).isEmpty();
        assertThat(anonymous.getAlgorithm()).isEmpty();
    }

    @Test
    void rejectsInvalidSizesAlgorithmsAndRelationshipsAsChildren() {
        // RSA implements Signature even when it represents public-key encryption.
        assertThatThrownBy(() ->
                        SignatureMaterial.builder(LOCATION).algorithm(new RSA(LOCATION)).build())
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DigestMaterial.builder(LOCATION).size(-1))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> DigestMaterial.builder(LOCATION).build().put(new ECDSA(LOCATION)))
                .isInstanceOf(IllegalArgumentException.class);
        var token = TokenMaterial.builder(LOCATION).build();
        assertThatThrownBy(() -> token.put(new SHA2(256, LOCATION)))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> token.put(SignatureMaterial.builder(LOCATION).build()))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
