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
package com.ibm.plugin.rules.detection.bc.digest;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import java.security.MessageDigest;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.FieldSource;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class BcProviderDigestsTest extends TestBase {
    @ParameterizedTest
    @FieldSource("com.ibm.plugin.rules.detection.bc.BouncyCastleJars#RELEASES")
    void test(String release) {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/bc/digest/BcProviderDigestsTestFile.java")
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release(release))
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(nodes).hasSize(1);
        // Whatever size is reported must be the one Bouncy Castle itself produces.
        nodes.getFirst()
                .hasChildOfType(DigestSize.class)
                .ifPresent(size ->
                        assertThat(size.asString())
                                .isEqualTo(
                                        actualSize(
                                                detectionStore
                                                        .getDetectionValues()
                                                        .getFirst()
                                                        .asString())));
    }

    @Nonnull
    private static String actualSize(@Nonnull String className) {
        try {
            MessageDigest digest =
                    (MessageDigest)
                            Class.forName("org.bouncycastle.jcajce.provider.digest." + className)
                                    .getConstructor()
                                    .newInstance();
            return String.valueOf(digest.getDigestLength() * Byte.SIZE);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }
}
