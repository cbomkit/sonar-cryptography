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
package com.ibm.plugin.rules.detection.pyca.asymmetric.RSA;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycaRSAMixedUseTest extends TestBase {
    @Test
    void signingAndDecryptingWithOneKeyKeepsBothUses() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pyca/asymmetric/RSA/PycaRSAMixedUseTestFile.py",
                this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> store,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).singleElement().isInstanceOf(PrivateKey.class);
        final INode key = nodes.getFirst();
        assertThat(key.getChildren())
                .containsKeys(Sign.class, Decrypt.class, PublicKeyEncryption.class)
                .doesNotContainKeys(Signature.class, ProbabilisticSignatureScheme.class);
        final INode rsa = key.getChildren().get(PublicKeyEncryption.class);
        assertThat(rsa).isInstanceOf(RSA.class);
        assertThat(rsa.hasChildOfType(MessageDigest.class)).isEmpty();
        final INode sign = key.getChildren().get(Sign.class);
        assertThat(sign.hasChildOfType(MessageDigest.class).map(INode::asString))
                .contains(findingId == 0 ? "SHA-256" : "SHA-384");
        if (findingId == 1) {
            assertThat(sign.hasChildOfType(ProbabilisticSignatureScheme.class).map(INode::asString))
                    .contains("RSA-PSS-MGF1");
        }

        final CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(key.deepCopy()));
        assertThat(output.getBom().getComponents())
                .filteredOn("name", findingId == 0 ? "RSA-2048" : "RSA-OAEP-SHA-256-MGF1-3072")
                .singleElement()
                .satisfies(component -> {
                    final var properties = component.getCryptoProperties().getAlgorithmProperties();
                    assertThat(properties.getPrimitive()).isEqualTo(Primitive.PKE);
                    assertThat(properties.getCryptoFunctions())
                            .contains(CryptoFunction.SIGN, CryptoFunction.DECRYPT);
                    assertThat(properties.getAlgorithmFamily()).isNull();
                });
    }
}
