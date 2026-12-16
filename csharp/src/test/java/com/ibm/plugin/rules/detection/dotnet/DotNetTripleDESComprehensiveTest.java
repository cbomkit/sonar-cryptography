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
package com.ibm.plugin.rules.detection.dotnet;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.engine.language.csharp.CSharpScanContext;
import com.ibm.engine.language.csharp.CSharpSymbol;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.model.CipherAction;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.KeySize;
import com.ibm.engine.model.Mode;
import com.ibm.engine.model.Padding;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.plugin.CSharpVerifier;
import com.ibm.plugin.TestBase;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

/**
 * Comprehensive test for all Triple DES (3DES)-related detection rules (DotNetTripleDES.java).
 *
 * <p>Covers all three TripleDES-related classes and their complete API surface:
 *
 * <ul>
 *   <li>TripleDES (abstract base)
 *   <li>TripleDESCryptoServiceProvider (derived from TripleDES, legacy CAPI)
 *   <li>TripleDESCng (derived from TripleDES, CNG-backed)
 * </ul>
 *
 * <p>TripleDES exposes no extra properties beyond those inherited from {@code SymmetricAlgorithm}
 * (unlike RC2's {@code EffectiveKeySize}), so the depending-rule set mirrors {@code DotNetDES}
 * exactly, plus a CNG-backed creation rule (mirroring {@code AesCng} in {@code DotNetAES}).
 *
 * <p>Each fixture method produces one finding. The 3DES name includes the key length and mode when
 * known. Padding remains a child of the cipher.
 */
class DotNetTripleDESComprehensiveTest extends TestBase {

    @Test
    void test() throws Exception {
        CSharpVerifier.verify(
                "rules/detection/dotnet/DotNetTripleDESComprehensiveTestFile.cs", this);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>
                            detectionStore,
            @Nonnull List<INode> nodes) {

        // Every top-level finding must be TRIPLEDES
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(detectionStore.getDetectionValues()).hasSize(1);
        IValue<CSharpTree> primary = detectionStore.getDetectionValues().get(0);
        assertThat(primary).isInstanceOf(ValueAction.class);
        assertThat(primary.asString()).isEqualTo("TRIPLEDES");

        switch (findingId) {

            // -----------------------------------------------------------------
            // Section 1: simple constructors
            // -----------------------------------------------------------------
            case 0, 1, 2, 3, 4 -> {
                assertThat(nodes).hasSize(1);
                assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
                assertThat(nodes.get(0).asString()).isEqualTo("3DES");
                assertNoChild(nodes.get(0), com.ibm.mapper.model.Padding.class);
            }

            // -----------------------------------------------------------------
            // Section 2a: property Mode setters
            // -----------------------------------------------------------------
            case 5 -> assertModeFindings(detectionStore, nodes, "CBC", "3DES-CBC");
            case 6 -> assertModeFindings(detectionStore, nodes, "ECB", "3DES-ECB");
            case 7 -> assertModeFindings(detectionStore, nodes, "CFB", "3DES-CFB");
            case 8 -> assertModeFindings(detectionStore, nodes, "OFB", "3DES-OFB");
            case 9 -> assertModeFindings(detectionStore, nodes, "CTS", "3DES-CTS");

            // -----------------------------------------------------------------
            // Section 2b: property KeySize setter
            // -----------------------------------------------------------------
            case 10 -> assertKeySizeFindings(detectionStore, nodes, "192", "3DES-192");

            // -----------------------------------------------------------------
            // Section 2c: property Padding setters
            // -----------------------------------------------------------------
            case 11 -> assertPaddingFindings(detectionStore, nodes, "PKCS7");
            case 12 -> assertPaddingFindings(detectionStore, nodes, "None");
            case 13 -> assertPaddingFindings(detectionStore, nodes, "Zeros");
            case 14 -> assertPaddingFindings(detectionStore, nodes, "ANSIX923");

            // -----------------------------------------------------------------
            // Section 2d: FeedbackSize without a feedback mode
            // -----------------------------------------------------------------
            case 15 -> {
                DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> fbStore =
                        getStoreOfValueType(
                                com.ibm.engine.model.BlockSize.class, detectionStore.getChildren());
                assertThat(fbStore).isNotNull();
                assertThat(fbStore.getDetectionValues()).hasSize(1);
                assertThat(fbStore.getDetectionValues().get(0).asString()).isEqualTo("8");
                assertThat(nodes).hasSize(1);
                assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
                assertThat(nodes.get(0).asString()).isEqualTo("3DES");
            }

            // -----------------------------------------------------------------
            // Section 2e: IV and Key setters — no detection rules for these
            // -----------------------------------------------------------------
            case 16, 17 -> {
                assertThat(nodes).hasSize(1);
                assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
                assertThat(nodes.get(0).asString()).isEqualTo("3DES");
            }

            // -----------------------------------------------------------------
            // Section 3: CreateEncryptor / CreateDecryptor
            // -----------------------------------------------------------------
            case 18, 19 -> assertEncryptFindings(detectionStore, nodes, "3DES");
            case 20, 21 -> assertDecryptFindings(detectionStore, nodes, "3DES");

            // -----------------------------------------------------------------
            // Sections 4–6: mode-specific encrypt, decrypt and Try* variants
            // -----------------------------------------------------------------
            case 22, 25, 28, 29 ->
                    assertModePaddingFindings(detectionStore, nodes, "CBC", "PKCS7", "3DES-CBC");
            case 23, 26, 30, 31 ->
                    assertModePaddingFindings(detectionStore, nodes, "ECB", "None", "3DES-ECB");
            case 24, 27, 32, 33 ->
                    assertModePaddingFindings(detectionStore, nodes, "CFB", "None", "3DES-CFB");

            // -----------------------------------------------------------------
            // Section 7: GenerateKey / GenerateIV
            // -----------------------------------------------------------------
            case 34 -> {
                // tdes.GenerateKey() → KeyGeneration functionality node
                DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>
                        genKeyStore =
                                getStoreOfValueType(
                                        ValueAction.class, detectionStore.getChildren());
                assertThat(genKeyStore).isNotNull();
                assertThat(genKeyStore.getDetectionValues().get(0).asString())
                        .isEqualTo("GenerateKey");
                assertThat(nodes).hasSize(1);
                assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
                assertThat(nodes.get(0).getChildren().get(KeyGeneration.class)).isNotNull();
            }
            case 35 -> {
                // tdes.GenerateIV() → Generate functionality node
                DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>
                        genIvStore =
                                getStoreOfValueType(
                                        ValueAction.class, detectionStore.getChildren());
                assertThat(genIvStore).isNotNull();
                assertThat(genIvStore.getDetectionValues().get(0).asString())
                        .isEqualTo("GenerateIV");
                assertThat(nodes).hasSize(1);
                assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
                assertThat(nodes.get(0).getChildren().get(Generate.class)).isNotNull();
            }

            // -----------------------------------------------------------------
            // Section 8: combined usage patterns
            // -----------------------------------------------------------------
            case 36 -> {
                // TestTripleDesCbcFullFlow: Mode=CBC, Padding=PKCS7, CreateEncryptor
                assertThat(nodes).hasSize(1);
                INode node = nodes.get(0);
                assertThat(node.getKind()).isEqualTo(BlockCipher.class);
                assertThat(node.asString()).isEqualTo("3DES-CBC");
                assertChild(node, com.ibm.mapper.model.Padding.class, "PKCS7");
                assertThat(node.getChildren().get(com.ibm.mapper.model.Mode.class)).isNotNull();
                assertThat(node.getChildren().get(Encrypt.class)).isNotNull();
            }
            case 37, 38, 42 ->
                    assertModePaddingFindings(detectionStore, nodes, "CBC", "PKCS7", "3DES-CBC");
            case 39 -> assertModePaddingFindings(detectionStore, nodes, "CFB", "None", "3DES-CFB8");
            case 40 -> assertEncryptFindings(detectionStore, nodes, "3DES");
            case 41 -> assertModePaddingFindings(detectionStore, nodes, "ECB", "None", "3DES-ECB");

            default -> throw new IllegalStateException("Unexpected findingId: " + findingId);
        }
    }

    // -------------------------------------------------------------------------
    // Assertion helpers
    // -------------------------------------------------------------------------

    private void assertModeFindings(
            @Nonnull DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> store,
            @Nonnull List<INode> nodes,
            @Nonnull String expectedMode,
            @Nonnull String expectedNodeString) {

        DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> modeStore =
                getStoreOfValueType(Mode.class, store.getChildren());
        assertThat(modeStore).isNotNull();
        assertThat(modeStore.getDetectionValues()).hasSize(1);
        assertThat(modeStore.getDetectionValues().get(0).asString()).isEqualTo(expectedMode);

        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
        assertThat(nodes.get(0).asString()).isEqualTo(expectedNodeString);
        assertThat(nodes.get(0).getChildren().get(com.ibm.mapper.model.Mode.class)).isNotNull();
    }

    private void assertKeySizeFindings(
            @Nonnull DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> store,
            @Nonnull List<INode> nodes,
            @Nonnull String expectedKeySize,
            @Nonnull String expectedNodeString) {

        DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> keySizeStore =
                getStoreOfValueType(KeySize.class, store.getChildren());
        assertThat(keySizeStore).isNotNull();
        assertThat(keySizeStore.getDetectionValues()).hasSize(1);
        assertThat(keySizeStore.getDetectionValues().get(0).asString()).isEqualTo(expectedKeySize);

        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
        assertThat(nodes.get(0).asString()).isEqualTo(expectedNodeString);
        assertThat(nodes.get(0).getChildren().get(KeyLength.class)).isNotNull();
        assertThat(nodes.get(0).getChildren().get(KeyLength.class).asString())
                .isEqualTo(expectedKeySize);
    }

    private void assertPaddingFindings(
            @Nonnull DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> store,
            @Nonnull List<INode> nodes,
            @Nonnull String expectedPadding) {

        DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> paddingStore =
                getStoreOfValueType(Padding.class, store.getChildren());
        assertThat(paddingStore).isNotNull();
        assertThat(paddingStore.getDetectionValues()).hasSize(1);
        assertThat(paddingStore.getDetectionValues().get(0).asString()).isEqualTo(expectedPadding);

        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
        assertThat(nodes.get(0).asString()).isEqualTo("3DES");
        assertChild(nodes.get(0), com.ibm.mapper.model.Padding.class, expectedPadding);
    }

    private void assertEncryptFindings(
            @Nonnull DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> store,
            @Nonnull List<INode> nodes,
            @Nonnull String expectedNodeString) {

        DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> encryptStore =
                getStoreOfValueType(CipherAction.class, store.getChildren());
        assertThat(encryptStore).isNotNull();
        assertThat(encryptStore.getDetectionValues()).hasSize(1);
        assertThat(encryptStore.getDetectionValues().get(0).asString()).isEqualTo("ENCRYPT");

        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
        assertThat(nodes.get(0).asString()).isEqualTo(expectedNodeString);
        assertThat(nodes.get(0).getChildren().get(Encrypt.class)).isNotNull();
    }

    private void assertDecryptFindings(
            @Nonnull DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> store,
            @Nonnull List<INode> nodes,
            @Nonnull String expectedNodeString) {

        DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> decryptStore =
                getStoreOfValueType(CipherAction.class, store.getChildren());
        assertThat(decryptStore).isNotNull();
        assertThat(decryptStore.getDetectionValues()).hasSize(1);
        assertThat(decryptStore.getDetectionValues().get(0).asString()).isEqualTo("DECRYPT");

        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
        assertThat(nodes.get(0).asString()).isEqualTo(expectedNodeString);
        assertThat(nodes.get(0).getChildren().get(Decrypt.class)).isNotNull();
    }

    /**
     * Asserts mode+padding findings using the translated node tree. Direct-mode methods
     * (EncryptCbc, TryDecryptEcb, etc.) place Mode and Padding in the same child detection store,
     * so check the padding directly on the translated cipher.
     */
    private void assertModePaddingFindings(
            @Nonnull DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> store,
            @Nonnull List<INode> nodes,
            @Nonnull String expectedMode,
            @Nonnull String expectedPadding,
            @Nonnull String expectedNodeString) {

        DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext> modeStore =
                getStoreOfValueType(Mode.class, store.getChildren());
        assertThat(modeStore).isNotNull();
        assertThat(modeStore.getDetectionValues())
                .anySatisfy(v -> assertThat(v.asString()).isEqualTo(expectedMode));

        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).getKind()).isEqualTo(BlockCipher.class);
        assertThat(nodes.get(0).asString()).isEqualTo(expectedNodeString);
        assertChild(nodes.get(0), com.ibm.mapper.model.Padding.class, expectedPadding);
    }
}
