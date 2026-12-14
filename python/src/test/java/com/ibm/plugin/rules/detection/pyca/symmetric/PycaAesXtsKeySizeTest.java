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
package com.ibm.plugin.rules.detection.pyca.symmetric;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.Size;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.plugin.TestBase;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycaAesXtsKeySizeTest extends TestBase {

    private record ExpectedFinding(
            @Nullable Integer combinedBits, @Nullable Integer aesBits, String oid) {}

    private static final List<ExpectedFinding> EXPECTED_FINDINGS =
            List.of(
                    new ExpectedFinding(256, 128, "1.3.111.2.1619.0.1.1"),
                    new ExpectedFinding(512, 256, "1.3.111.2.1619.0.1.2"),
                    new ExpectedFinding(null, null, "2.16.840.1.101.3.4.1"),
                    new ExpectedFinding(192, null, "2.16.840.1.101.3.4.1"));

    @Test
    void test() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pyca/symmetric/PycaAesXtsKeySizeTestFile.py", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        final ExpectedFinding expected = EXPECTED_FINDINGS.get(findingId);

        /*
         * Detection Store
         */
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        final IValue<Tree> algorithm = detectionStore.getDetectionValues().getFirst();
        assertThat(algorithm).isInstanceOf(Algorithm.class);
        assertThat(algorithm.asString()).isEqualTo("AES");

        final var modeStore =
                getStoreOfValueType(com.ibm.engine.model.Mode.class, detectionStore.getChildren());
        assertThat(modeStore).isNotNull();
        assertThat(modeStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(modeStore.getDetectionValues())
                .extracting(IValue::asString)
                .containsExactly("XTS");

        final var keySizeStore = getStoreOfValueType(KeySize.class, detectionStore.getChildren());
        if (expected.combinedBits() == null) {
            assertThat(keySizeStore).isNull();
        } else {
            assertThat(keySizeStore).isNotNull();
            assertThat(keySizeStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
            assertThat(keySizeStore.getDetectionValues())
                    .singleElement()
                    .isInstanceOfSatisfying(
                            KeySize.class,
                            keySize -> {
                                assertThat(keySize.getValue()).isEqualTo(expected.combinedBits());
                                assertThat(keySize.getUnitType()).isEqualTo(Size.UnitType.BIT);
                            });
        }

        /*
         * Translation
         */
        assertThat(nodes).hasSize(1);
        final INode blockCipher = nodes.getFirst();
        assertThat(blockCipher.getKind()).isEqualTo(BlockCipher.class);
        assertThat(blockCipher.asString())
                .isEqualTo(
                        expected.aesBits() == null
                                ? "AES-XTS"
                                : "AES-" + expected.aesBits() + "-XTS");
        assertThat(blockCipher.hasChildOfType(Mode.class).map(INode::asString)).contains("XTS");
        assertThat(blockCipher.hasChildOfType(BlockSize.class).map(INode::asString))
                .contains("128");
        assertThat(blockCipher.hasChildOfType(Oid.class).map(INode::asString))
                .contains(expected.oid());
        assertThat(
                        blockCipher
                                .hasChildOfType(KeyLength.class)
                                .map(node -> ((KeyLength) node).getValue()))
                .isEqualTo(Optional.ofNullable(expected.aesBits()));
    }
}
