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
package com.ibm.plugin.rules.detection.gocrypto;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.go.GoScanContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.reorganizer.Reorganizer;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.translation.reorganizer.GoReorganizerRules;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.testing.GoVerifier;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.checks.GoCheck;

class GoCryptoRSAMixedUseTest extends TestBase {
    GoCryptoRSAMixedUseTest() {
        super(RuleSets.rulesOf(GoCryptoRSA.class));
    }

    @Test
    void signingAndDecryptingWithOneKeyKeepsTheGeneratedRsa() {
        GoVerifier.verify("rules/detection/gocrypto/GoCryptoRSAMixedUseTestFile.go", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> store,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).singleElement().isInstanceOf(RSA.class);
        // Go reports each call separately. Only the signing call itself is a signature.
        final INode root = nodes.getFirst();
        if (findingId == 1) {
            assertThat(root.getKind()).isEqualTo(Signature.class);
            assertThat(root.hasChildOfType(PublicKeyEncryption.class).map(INode::asString))
                    .contains("RSA-2048");
        } else {
            assertThat(root.getKind()).isEqualTo(PublicKeyEncryption.class);
            assertThat(root.hasChildOfType(Signature.class)).isEmpty();
            if (findingId == 2) {
                assertThat(root.hasChildOfType(Padding.class).map(INode::asString))
                        .contains("PKCS1");
            }
        }
    }

    @Test
    void theGoReorganizerKeepsRsaWhenBothOperationsAreOnThePrivateKey() {
        final var location = new DetectionLocation("mixed.go", 1, 1, List.of(), "go");
        final RSA rsa = new RSA(2048, location);
        final PrivateKey key = new PrivateKey((PublicKeyEncryption) rsa);
        key.put(new Sign(location));
        key.put(new Decrypt(location));

        final var roots = new Reorganizer(GoReorganizerRules.rules()).reorganize(List.of(key));

        assertThat(roots).singleElement().isSameAs(key);
        assertThat(key.hasChildOfType(PublicKeyEncryption.class)).containsSame(rsa);
        assertThat(key.hasChildOfType(Signature.class)).isEmpty();
    }
}
