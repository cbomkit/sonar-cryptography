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
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CxxVerifier;
import com.ibm.plugin.TestBase;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;

/**
 * The cipher functions, such as {@code EVP_aes_256_gcm()}, and the CFB macros of {@code evp.h},
 * such as {@code EVP_aes_256_cfb()}. The fixture's comments fix the issue of every call; this test
 * checks what each call is detected as.
 */
class OpenSslEvpCipherFunctionsTest extends TestBase {

    private final List<String> functions = new ArrayList<>();

    @Test
    void test() {
        CxxVerifier.verify("rules/detection/openssl/evp/OpenSslEvpCipherFunctionsTestFile.c", this);
    }

    /**
     * Every function of the shared mapper has a rule, and so has each macro, which stands for one
     * of them: every function is detected once as itself, and once more for each macro of it.
     */
    @AfterEach
    void everyCipherFunctionIsDetected() {
        final Set<String> all = OpenSslCipherMapper.functions();
        assertThat(functions).containsAll(all);
        assertThat(functions).hasSize(all.size() + 19 + 1);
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
        // Detection: the function is the action, which names the cipher by itself.
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(CipherContext.class);
        assertThat(detectionStore.getChildren()).isEmpty();
        final List<IValue<AstNode>> values = detectionStore.getDetectionValues();
        assertThat(values).hasSize(1);
        assertThat(values.get(0)).isInstanceOf(ValueAction.class);
        final String function = values.get(0).asString();
        assertThat(OpenSslCipherMapper.functions()).contains(function);
        functions.add(function);

        // Translation: one cipher of the OpenSSL library. Its name and kind are in the fixture.
        assertThat(nodes).hasSize(1);
        assertThat(nodes.get(0).getLibrary()).contains("openssl");
    }
}
