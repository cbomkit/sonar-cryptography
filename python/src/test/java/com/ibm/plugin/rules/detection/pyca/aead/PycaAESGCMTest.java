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
import com.ibm.engine.model.CipherAction;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.context.SecretKeyContext;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.SecretKey;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PycaAESGCMTest extends TestBase {
    private final CBOMOutputFile cbom = new CBOMOutputFile();

    @Test
    void test() {
        PythonCheckVerifier.verify(
                "src/test/files/rules/detection/pyca/aead/PycaAESGCMTestFile.py", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        if (findingId == 1) {
            assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
            assertThat(detectionStore.getDetectionValues())
                    .singleElement()
                    .satisfies(v -> assertThat(v.asString()).isEqualTo("AESGCM"));
            assertThat(nodes).hasSize(1);
            final INode cipher = nodes.getFirst();
            assertThat(cipher.asString()).isEqualTo("AES-128-GCM");
            assertThat(cipher.getKind()).isEqualTo(AuthenticatedEncryption.class);
            assertThat(cipher.hasChildOfType(KeyLength.class).map(INode::asString)).contains("128");
            assertThat(cipher.hasChildOfType(Oid.class).map(INode::asString))
                    .contains("2.16.840.1.101.3.4.1.6");
            assertThat(cipher.getChildren()).containsKeys(Encrypt.class, Decrypt.class);

            cbom.add(nodes.stream().map(INode::deepCopy).toList());
            assertThat(cbom.getBom().getComponents())
                    .filteredOn(c -> c.getCryptoProperties().getAssetType() == AssetType.ALGORITHM)
                    .singleElement()
                    .satisfies(c -> {
                        assertThat(c.getName()).isEqualTo("AES-128-GCM");
                        assertThat(c.getEvidence().getOccurrences()).hasSize(2);
                        final AlgorithmProperties properties =
                                c.getCryptoProperties().getAlgorithmProperties();
                        assertThat(properties.getPrimitive()).isEqualTo(Primitive.AE);
                        assertThat(properties.getCryptoFunctions())
                                .containsExactlyInAnyOrder(
                                        CryptoFunction.KEYGEN,
                                        CryptoFunction.ENCRYPT,
                                        CryptoFunction.DECRYPT);
                    });
            return;
        }
        /*
         * Detection Store
         */
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        IValue<Tree> value = detectionStore.getDetectionValues().get(0);
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(SecretKeyContext.class);
        assertThat(value).isInstanceOf(KeySize.class);
        if (findingId == 2) {
            assertThat(value.asString()).isEqualTo("256");
            assertThat(nodes).hasSize(1);
            assertThat(
                            nodes.getFirst()
                                    .hasChildOfType(AuthenticatedEncryption.class)
                                    .map(INode::asString))
                    .contains("AES-256-GCM");
            return;
        }
        assertThat(value.asString()).isEqualTo("128");
        cbom.add(nodes.stream().map(INode::deepCopy).toList());

        assertThat(detectionStore.getChildren()).hasSize(2);

        DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> store =
                detectionStore.getChildren().get(0);
        IValue<Tree> decryptValue = store.getDetectionValues().get(0);
        assertThat(store.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(decryptValue).isInstanceOf(CipherAction.class);
        assertThat(decryptValue.asString()).isEqualTo("DECRYPT");

        store = detectionStore.getChildren().get(1);
        IValue<Tree> encryptValue = store.getDetectionValues().get(0);
        assertThat(store.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(encryptValue).isInstanceOf(CipherAction.class);
        assertThat(encryptValue.asString()).isEqualTo("ENCRYPT");

        /*
         * Translation
         */

        assertThat(nodes).hasSize(1);

        // SecretKey
        INode secretKeyNode = nodes.get(0);
        assertThat(secretKeyNode.getKind()).isEqualTo(SecretKey.class);
        assertThat(secretKeyNode.getChildren()).hasSize(4);
        assertThat(secretKeyNode.asString()).isEqualTo("AES");

        // AuthenticatedEncryption under SecretKey
        INode authenticatedEncryptionNode =
                secretKeyNode.getChildren().get(AuthenticatedEncryption.class);
        assertThat(authenticatedEncryptionNode).isNotNull();
        assertThat(authenticatedEncryptionNode.getChildren()).hasSize(4);
        assertThat(authenticatedEncryptionNode.asString()).isEqualTo("AES-128-GCM");

        // Mode under AuthenticatedEncryption under SecretKey
        INode modeNode = authenticatedEncryptionNode.getChildren().get(Mode.class);
        assertThat(modeNode).isNotNull();
        assertThat(modeNode.getChildren()).isEmpty();
        assertThat(modeNode.asString()).isEqualTo("GCM");

        // BlockSize under AuthenticatedEncryption under SecretKey
        INode blockSizeNode = authenticatedEncryptionNode.getChildren().get(BlockSize.class);
        assertThat(blockSizeNode).isNotNull();
        assertThat(blockSizeNode.getChildren()).isEmpty();
        assertThat(blockSizeNode.asString()).isEqualTo("128");

        // Oid under AuthenticatedEncryption under SecretKey
        INode oidNode = authenticatedEncryptionNode.getChildren().get(Oid.class);
        assertThat(oidNode).isNotNull();
        assertThat(oidNode.getChildren()).isEmpty();
        assertThat(oidNode.asString()).isEqualTo("2.16.840.1.101.3.4.1.6");

        // KeyLength under AuthenticatedEncryption under SecretKey
        INode keyLengthNode = authenticatedEncryptionNode.getChildren().get(KeyLength.class);
        assertThat(keyLengthNode).isNotNull();
        assertThat(keyLengthNode.getChildren()).isEmpty();
        assertThat(keyLengthNode.asString()).isEqualTo("128");

        // Encrypt under SecretKey
        INode encryptNode = secretKeyNode.getChildren().get(Encrypt.class);
        assertThat(encryptNode).isNotNull();
        assertThat(encryptNode.getChildren()).isEmpty();
        assertThat(encryptNode.asString()).isEqualTo("ENCRYPT");

        // Decrypt under SecretKey
        INode decryptNode = secretKeyNode.getChildren().get(Decrypt.class);
        assertThat(decryptNode).isNotNull();
        assertThat(decryptNode.getChildren()).isEmpty();
        assertThat(decryptNode.asString()).isEqualTo("DECRYPT");

        // Generate under SecretKey
        INode generateNode = secretKeyNode.getChildren().get(KeyGeneration.class);
        assertThat(generateNode).isNotNull();
        assertThat(generateNode.getChildren()).isEmpty();
        assertThat(generateNode.asString()).isEqualTo("KEYGENERATION");
    }
}
