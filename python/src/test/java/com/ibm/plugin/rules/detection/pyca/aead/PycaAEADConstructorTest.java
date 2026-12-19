/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package com.ibm.plugin.rules.detection.pyca.aead;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

/**
 * AEAD ciphers are reported at their constructor even when the key does not come from {@code
 * generate_key}. The key length is unknown there and must not be guessed.
 */
class PycaAEADConstructorTest extends TestBase {
    @Test
    void test() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pyca/aead/PycaAEADConstructorTestFile.py", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        IValue<Tree> value = detectionStore.getDetectionValues().get(0);
        assertThat(value).isInstanceOf(ValueAction.class);
        assertThat(nodes).hasSize(1);
        INode cipher = nodes.get(0);

        // Depending rules that matched nothing leave empty stores behind.
        final List<String> actions =
                detectionStore.getChildren().stream()
                        .flatMap(child -> child.getDetectionValues().stream())
                        .map(IValue::asString)
                        .toList();

        assertThat(cipher.getChildren()).doesNotContainKey(KeyLength.class);
        if (findingId > 3) {
            final int other = findingId - 4;
            assertThat(value.asString())
                    .isEqualTo(List.of("AESOCB3", "AESSIV", "AESCCM").get(other));
            assertThat(cipher.asString())
                    .isEqualTo(List.of("AES-OCB", "AES-SIV", "AES-CCM").get(other));
            assertThat(actions)
                    .containsExactly(List.of("ENCRYPT", "ENCRYPT", "DECRYPT").get(other));
            return;
        }
        assertThat(cipher.getKind()).isEqualTo(AuthenticatedEncryption.class);
        if (findingId == 1) {
            assertThat(value.asString()).isEqualTo("ChaCha20Poly1305");
            assertThat(cipher.asString()).isEqualTo("ChaCha20-Poly1305");
            return;
        }
        assertThat(value.asString()).isEqualTo("AESGCM");
        assertThat(cipher.asString()).isEqualTo("AES-GCM");
        assertThat(cipher.getChildren().get(Mode.class).asString()).isEqualTo("GCM");
        if (findingId == 2) {
            assertThat(actions).containsExactly("DECRYPT");
            assertThat(cipher.getChildren())
                    .containsKey(Decrypt.class)
                    .doesNotContainKey(Encrypt.class);
        } else {
            assertThat(actions).containsExactly("ENCRYPT");
            assertThat(cipher.getChildren())
                    .containsKey(Encrypt.class)
                    .doesNotContainKey(Decrypt.class);
        }
    }
}
