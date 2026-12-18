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
package com.ibm.plugin.rules.detection;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.language.cxx.CxxLanguageTranslation;
import com.ibm.engine.model.CipherAction;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.CipherActionFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.mapper.model.INode;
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
 * A depending rule that declares {@code receivesFollowedObject()} follows the object into the
 * argument it declares, and into no other: from the variable a call's result is stored in, from an
 * unstored result, and from a parameter that declares depending rules.
 */
class CxxFollowedObjectPositionTest extends TestBase {

    private final List<String> found = new ArrayList<>();

    CxxFollowedObjectPositionTest() {
        super(RuleSets.rulesOf(PositionRules.class));
    }

    @Test
    void test() {
        CxxVerifier.verify("rules/detection/CxxFollowedObjectPositionTestFile.c", this);
        assertThat(found)
                .containsExactly(
                        "4:EVP_aes_256_gcm>5:ENCRYPT",
                        "9:EVP_aes_256_gcm>9:ENCRYPT",
                        "10:EVP_aes_256_gcm>10:ENCRYPT",
                        "17:EVP_aes_256_gcm",
                        "19:EVP_aes_256_gcm",
                        "24:EVP_aes_256_gcm",
                        "26:EVP_aes_256_gcm",
                        "27:EVP_aes_256_gcm",
                        "32:EVP_CIPHER_CTX_new>34:copy",
                        "33:EVP_CIPHER_CTX_new",
                        "40:SHA256>41:final",
                        "45:SHA256>46:final",
                        "52:SHA256");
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
        final List<String> trace = new ArrayList<>(describe(detectionStore));
        assertThat(trace).hasSize(1);
        for (DetectionStore<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                child : detectionStore.getChildren()) {
            // a followed rule keeps its store even when it matched no call
            trace.addAll(describe(child));
            assertThat(child.getChildren()).isEmpty();
        }
        found.add(String.join(">", trace));
    }

    /** The line and value of every value of a store, each matched call adding its own. */
    @Nonnull
    private static List<String> describe(
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            store) {
        return store.getDetectionValues().stream()
                .map(value -> value.getLocation().getTokenLine() + ":" + value.asString())
                .toList();
    }

    /**
     * {@code EVP_aes_256_gcm()} is followed into the cipher {@code EVP_EncryptInit_ex} takes
     * second, {@code EVP_CIPHER_CTX_new()} into the source {@code EVP_CIPHER_CTX_copy} takes
     * second, and {@code SHA256_Init(c)} declares its handle parameter, followed into the context
     * {@code SHA256_Final} takes second. Each followed call adds a value of its own.
     */
    @LibraryVersions(library = "openssl", note = "test rules")
    static final class PositionRules extends DetectionRuleSet<AstNode> {

        // int EVP_EncryptInit_ex(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *type, ENGINE *impl,
        //                        const unsigned char *key, const unsigned char *iv)
        private static final IDetectionRule<AstNode> ENCRYPT_INIT =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_EncryptInit_ex")
                        .shouldBeDetectedAs(new CipherActionFactory<>(CipherAction.Action.ENCRYPT))
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .receivesFollowedObject()
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .buildForContext(new CipherContext())
                        .withoutDependingDetectionRules();

        private static final IDetectionRule<AstNode> AES_256_GCM =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_aes_256_gcm")
                        .shouldBeDetectedAs(new ValueActionFactory<>("EVP_aes_256_gcm"))
                        .withoutParameters()
                        .buildForContext(new CipherContext())
                        .withDependingDetectionRules(List.of(ENCRYPT_INIT));

        // int EVP_CIPHER_CTX_copy(EVP_CIPHER_CTX *out, const EVP_CIPHER_CTX *in)
        private static final IDetectionRule<AstNode> CIPHER_CTX_COPY =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_CIPHER_CTX_copy")
                        .shouldBeDetectedAs(new ValueActionFactory<>("copy"))
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .receivesFollowedObject()
                        .buildForContext(new CipherContext())
                        .withoutDependingDetectionRules();

        private static final IDetectionRule<AstNode> CIPHER_CTX_NEW =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_CIPHER_CTX_new")
                        .shouldBeDetectedAs(new ValueActionFactory<>("EVP_CIPHER_CTX_new"))
                        .withoutParameters()
                        .buildForContext(new CipherContext())
                        .withDependingDetectionRules(List.of(CIPHER_CTX_COPY));

        // int SHA256_Final(unsigned char *md, SHA256_CTX *c)
        private static final IDetectionRule<AstNode> SHA256_FINAL =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("SHA256_Final")
                        .shouldBeDetectedAs(new ValueActionFactory<>("final"))
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .receivesFollowedObject()
                        .buildForContext(new DigestContext())
                        .withoutDependingDetectionRules();

        private static final IDetectionRule<AstNode> SHA256_INIT =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("SHA256_Init")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA256"))
                        .withMethodParameter(MethodMatcher.ANY)
                        .addDependingDetectionRules(List.of(SHA256_FINAL))
                        .buildForContext(new DigestContext())
                        .withoutDependingDetectionRules();

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return List.of(AES_256_GCM, CIPHER_CTX_NEW, SHA256_INIT);
        }
    }
}
