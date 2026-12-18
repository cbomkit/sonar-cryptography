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
package com.ibm.plugin.rules.detection.openssl.evp;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/**
 * The selection of a cipher by name, with {@code EVP_CIPHER_fetch} and {@code
 * EVP_get_cipherbyname}: the name each call is detected with, and what it translates to. A name
 * that OpenSSL does not register, or that {@code EVP_get_cipherbyname} does not look up, is
 * captured but translates to nothing.
 */
class OpenSslEvpCipherTest extends TestBase {

    private final List<String> found = new ArrayList<>();

    @Test
    void test() {
        CxxVerifier.verify("rules/detection/openssl/evp/OpenSslEvpCipherTestFile.c", this);
        assertThat(found)
                .containsExactly(
                        "4:FETCH:AES-256-GCM:AES-256-GCM",
                        "9:FETCH:aes128:AES-128-CBC",
                        "10:FETCH:DES3:3DES-168-CBC",
                        "15:FETCH:ChaCha20-Poly1305:ChaCha20-Poly1305",
                        "19:FETCH:AES-128-SIV:AES-128-SIV",
                        "24:FETCH:AES-128-CFB128:-",
                        "38:BY_NAME:DES-EDE3-CBC:3DES-168-CBC",
                        "40:BY_NAME:SM4-OFB128:SM4-OFB",
                        "45:BY_NAME:AES-128-SIV:-",
                        "46:BY_NAME:SM4-GCM:-");
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(detectionStore.getActionValue()).isEmpty();
        assertThat(detectionStore.getChildren()).isEmpty();
        final List<IValue<AstNode>> values = detectionStore.getDetectionValues();
        assertThat(values).hasSize(1);
        assertThat(values.get(0)).isInstanceOf(Algorithm.class);
        assertThat(nodes).hasSizeLessThanOrEqualTo(1);

        final String selection =
                detectionStore
                        .getDetectionValueContext()
                        .get(OpenSslEvpCipher.SELECTION)
                        .orElseThrow();
        found.add(
                values.get(0).getLocation().getTokenLine()
                        + ":"
                        + selection
                        + ":"
                        + values.get(0).asString()
                        + ":"
                        + nodes.stream().map(INode::asString).findFirst().orElse("-"));

        if (findingId == 0) {
            // AES-256-GCM, with its key length, mode and OID
            final INode cipher = nodes.get(0);
            assertThat(cipher.getLibrary()).contains("openssl");
            assertThat(cipher.hasChildOfType(KeyLength.class).map(INode::asString)).contains("256");
            assertThat(cipher.hasChildOfType(Mode.class).map(INode::asString)).contains("GCM");
            assertThat(cipher.hasChildOfType(Oid.class).map(INode::asString))
                    .contains("2.16.840.1.101.3.4.1.46");
        }
    }
}
