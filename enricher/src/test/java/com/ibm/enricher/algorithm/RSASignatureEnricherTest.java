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
package com.ibm.enricher.algorithm;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.enricher.Enricher;
import com.ibm.enricher.TestBase;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.padding.PKCS1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class RSASignatureEnricherTest extends TestBase {
    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "TEST");

    private final RSASignatureEnricher enricher = new RSASignatureEnricher();

    @Test
    void pkcs1PaddingWithASignOperationIsAPkcs1Signature() {
        // .NET RSA.SignData(data, SHA256, RSASignaturePadding.Pkcs1), after the padding lift.
        final RSA rsa = new RSA(2048, LOCATION);
        rsa.put(new PKCS1(LOCATION));
        final Sign sign = new Sign(LOCATION);
        sign.put(new SHA2(256, LOCATION));
        rsa.put(sign);

        final INode enriched = enricher.enrich(rsa);

        assertThat(enriched).isInstanceOf(RSA.class);
        assertThat(enriched.getKind()).isEqualTo(Signature.class);
        assertThat(enriched.asString()).isEqualTo("RSA-PKCS1-1.5-SHA-256");
        assertThat(enriched.hasChildOfType(KeyLength.class).map(INode::asString)).hasValue("2048");
        assertThat(enriched.hasChildOfType(Padding.class).map(INode::asString)).hasValue("PKCS1");
        assertThat(enriched.hasChildOfType(Sign.class)).isPresent();
        assertThat(sign.hasChildOfType(MessageDigest.class)).isEmpty();
    }

    @Test
    void pssPaddingIsAPssSignatureWithoutTheRsaOid() {
        // .NET RSA.SignData(data, SHA512, RSASignaturePadding.Pss).
        final RSA rsa = new RSA(4096, LOCATION);
        rsa.put(new Padding("PSS", LOCATION));
        final Sign sign = new Sign(LOCATION);
        sign.put(new SHA2(512, LOCATION));
        rsa.put(sign);

        final INode enriched = enricher.enrich(rsa);

        assertThat(enriched).isInstanceOf(RSAssaPSS.class);
        assertThat(enriched.getKind()).isEqualTo(ProbabilisticSignatureScheme.class);
        assertThat(enriched.hasChildOfType(Padding.class)).isEmpty();
        assertThat(enriched.hasChildOfType(Oid.class)).isEmpty();
        assertThat(enriched.hasChildOfType(KeyLength.class).map(INode::asString)).hasValue("4096");
        assertThat(enriched.hasChildOfType(MessageDigest.class).map(INode::asString))
                .hasValue("SHA-512");
        assertThat(enriched.hasChildOfType(Sign.class)).isPresent();
    }

    @Test
    void pssPaddingWithoutAnOperationIsStillPss() {
        // OpenSSL EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING): PSS only signs.
        final RSA rsa = new RSA(LOCATION);
        rsa.put(new Padding("PSS", LOCATION));

        assertThat(enricher.enrich(rsa)).isInstanceOf(RSAssaPSS.class);
    }

    @Test
    void probabilisticRsaIsTheSameNodeAsRsaPss() {
        final RSA rsa = new RSA(ProbabilisticSignatureScheme.class, LOCATION);
        rsa.put(new SHA2(256, LOCATION));

        final INode enriched = enricher.enrich(rsa);

        assertThat(enriched).isInstanceOf(RSAssaPSS.class);
        assertThat(enriched.asString()).isEqualTo("RSA-PSS");
        assertThat(enriched.hasChildOfType(MessageDigest.class).map(INode::asString))
                .hasValue("SHA-256");
    }

    @Test
    void theEnricherChainGivesPssItsOwnOid() {
        final RSA rsa = new RSA(LOCATION);
        rsa.put(new Padding("PSS", LOCATION));
        rsa.put(new Verify(LOCATION));

        final List<INode> enriched = new Enricher().enrich(Optional.empty(), List.of(rsa));

        assertThat(enriched.getFirst().hasChildOfType(Oid.class).map(INode::asString))
                .hasValue("1.2.840.113549.1.1.10");
    }

    @Test
    void pkcs1PaddingThatAlsoEncryptsIsNotGuessedToBeASignature() {
        final RSA rsa = new RSA(LOCATION);
        rsa.put(new PKCS1(LOCATION));
        rsa.put(new Sign(LOCATION));
        rsa.put(new Encrypt(LOCATION));

        final INode enriched = enricher.enrich(rsa);

        assertThat(enriched).isSameAs(rsa);
        assertThat(enriched.getKind()).isEqualTo(PublicKeyEncryption.class);
    }

    @Test
    void pkcs1PaddingWithoutAnOperationStaysEncryption() {
        final RSA rsa = new RSA(LOCATION);
        rsa.put(new PKCS1(LOCATION));

        assertThat(enricher.enrich(rsa)).isSameAs(rsa);
    }

    @Test
    void oaepIsNeverASignature() {
        final RSA rsa = new RSA(LOCATION);
        rsa.put(new OAEP(LOCATION));
        rsa.put(new Sign(LOCATION));

        assertThat(enricher.enrich(rsa)).isSameAs(rsa);
    }

    @Test
    void disagreeingDigestsStayOnTheirOperations() {
        final RSA rsa = new RSA(LOCATION);
        rsa.put(new PKCS1(LOCATION));
        final Sign sign = new Sign(LOCATION);
        sign.put(new SHA2(256, LOCATION));
        rsa.put(sign);
        final Verify verify = new Verify(LOCATION);
        verify.put(new SHA2(384, LOCATION));
        rsa.put(verify);

        final INode enriched = enricher.enrich(rsa);

        assertThat(enriched.getKind()).isEqualTo(Signature.class);
        assertThat(enriched.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(sign.hasChildOfType(MessageDigest.class)).isPresent();
        assertThat(verify.hasChildOfType(MessageDigest.class)).isPresent();
    }

    @Test
    void aKeyThatSignsMakesItsRsaASignature() {
        // A .NET certificate key: the padding is on the algorithm, the operation on the key.
        final RSA rsa = new RSA(LOCATION);
        rsa.put(new PKCS1(LOCATION));
        final PrivateKey key = new PrivateKey((PublicKeyEncryption) rsa);
        final Sign sign = new Sign(LOCATION);
        sign.put(new SHA2(256, LOCATION));
        key.put(sign);

        final INode enriched = enricher.enrich(key);

        assertThat(enriched).isSameAs(key);
        assertThat(key.hasChildOfType(PublicKeyEncryption.class)).isEmpty();
        final INode signature = key.hasChildOfType(Signature.class).orElseThrow();
        assertThat(signature.asString()).isEqualTo("RSA-PKCS1-1.5-SHA-256");
        assertThat(sign.hasChildOfType(MessageDigest.class)).isEmpty();
    }
}
