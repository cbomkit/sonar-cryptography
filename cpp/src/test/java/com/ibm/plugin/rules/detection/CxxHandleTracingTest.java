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
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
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
 * Depending rules follow a C handle into the calls given it as their first argument: from the
 * variable a call's result is stored in, and from a parameter that declares depending rules.
 */
class CxxHandleTracingTest extends TestBase {

    private final List<String> found = new ArrayList<>();

    CxxHandleTracingTest() {
        super(RuleSets.rulesOf(HandleRules.class));
    }

    @Test
    void test() {
        CxxVerifier.verify("rules/detection/CxxHandleTracingTestFile.c", this);
        assertThat(found)
                .containsExactly(
                        "4:EVP_MD_CTX_new>5:SHA2-256",
                        "10:EVP_MD_CTX_new>11:SHA2-384",
                        "16:EVP_MD_CTX_new>16:SHA2-224",
                        "23:EVP_MD_CTX_new>25:SHA2-256",
                        "24:EVP_MD_CTX_new>26:SHA2-512",
                        "31:EVP_MD_CTX_new>31:SHA2-256",
                        "33:EVP_MD_CTX_new>33:SHA2-384",
                        "34:EVP_MD_CTX_new>34:SHA2-224",
                        "35:EVP_MD_CTX_new>35:SHA2-512",
                        "43:EVP_MD_CTX_new",
                        "44:EVP_MD_CTX_new",
                        "45:EVP_MD_CTX_new",
                        "46:EVP_MD_CTX_new",
                        "47:EVP_MD_CTX_new",
                        "48:EVP_MD_CTX_new",
                        "53:EVP_MD_CTX_new",
                        "59:EVP_MD_CTX_new",
                        "67:EVP_MD_CTX_new",
                        "70:EVP_MD_CTX_new",
                        "76:EVP_MD_CTX_new>77:SHA2-256",
                        "84:EVP_MD_CTX_new",
                        "90:EVP_MD_CTX_new",
                        "98:SHA256>99:stack>100:parenthesized",
                        "107:SHA256>108:parameter",
                        "115:SHA256",
                        "117:SHA256",
                        "124:SHA256>125:tested",
                        "135:SHA256>136:first>138:second",
                        "137:SHA256>136:first>138:second",
                        "143:EVP_MD_CTX_new",
                        "145:EVP_MD_CTX_new");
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
     * {@code EVP_MD_CTX_new()} returns the handle, followed into {@code EVP_DigestInit_ex}; {@code
     * SHA256_Init(c)} declares its handle parameter, followed into {@code SHA256_Update}. The
     * digest of {@code EVP_DigestInit_ex} is named by a string, so that a followed call shows in
     * the CBOM, and {@code SHA256_Update} detects its data, so that every followed call adds a
     * value of its own.
     */
    @LibraryVersions(library = "openssl", note = "test rules")
    static final class HandleRules extends DetectionRuleSet<AstNode> {

        private static final IDetectionRule<AstNode> DIGEST_INIT =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_DigestInit_ex")
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .shouldBeDetectedAs(new AlgorithmFactory<>())
                        .withMethodParameter(MethodMatcher.ANY)
                        .buildForContext(new DigestContext())
                        .withoutDependingDetectionRules();

        private static final IDetectionRule<AstNode> MD_CTX_NEW =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("EVP_MD_CTX_new")
                        .shouldBeDetectedAs(new ValueActionFactory<>("EVP_MD_CTX_new"))
                        .withoutParameters()
                        .buildForContext(new DigestContext())
                        .withDependingDetectionRules(List.of(DIGEST_INIT));

        private static final IDetectionRule<AstNode> SHA256_UPDATE =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("SHA256_Update")
                        .withMethodParameter(MethodMatcher.ANY)
                        .withMethodParameter(MethodMatcher.ANY)
                        .shouldBeDetectedAs(new AlgorithmFactory<>())
                        .withMethodParameter(MethodMatcher.ANY)
                        .buildForContext(new DigestContext())
                        .withoutDependingDetectionRules();

        private static final IDetectionRule<AstNode> SHA256_INIT =
                new DetectionRuleBuilder<AstNode>()
                        .createDetectionRule()
                        .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                        .forMethods("SHA256_Init")
                        .shouldBeDetectedAs(new ValueActionFactory<>("SHA256"))
                        .withMethodParameter(MethodMatcher.ANY)
                        .addDependingDetectionRules(List.of(SHA256_UPDATE))
                        .buildForContext(new DigestContext())
                        .withoutDependingDetectionRules();

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return List.of(MD_CTX_NEW, SHA256_INIT);
        }
    }
}
