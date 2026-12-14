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
import com.sonar.cxx.sslr.api.AstNode;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;

/**
 * Detection rules for the message digests of OpenSSL's EVP API: the functions that return a digest,
 * such as {@code EVP_sha256()}, and the functions that select one by name, such as {@code
 * EVP_MD_fetch}.
 *
 * <p>A digest function names its digest, so its rule detects the call itself, with the name of the
 * digest as the action. {@code EVP_DigestInit_ex(ctx, EVP_sha256(), NULL)} is therefore reported
 * where the digest is created, as {@code EVP_sha256()}.
 *
 * <p>{@code EVP_md5_sha1}, {@code EVP_mdc2} and {@code EVP_md_null} have no rule: the mapper has no
 * model for the first two, and the third is no digest. {@code EVP_get_digestbynid(NID_sha256)} is a
 * macro in {@code evp.h}, which the scan does not read, so it is not detected.
 */
@LibraryVersions(library = "openssl", note = "every release")
public final class OpenSslEvpDigest extends DetectionRuleSet<AstNode> {

    /** The digest functions and the lookup by name that {@code libcrypto.num} lists in 1.1.0. */
    @LibraryVersions(library = "openssl", since = "1.1.0", note = "listed in 1.1.0")
    static final class Since110 extends DetectionRuleSet<AstNode> {

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return Stream.concat(
                            digestFunctions(
                                    Map.ofEntries(
                                            Map.entry("EVP_md2", "MD2"),
                                            Map.entry("EVP_md4", "MD4"),
                                            Map.entry("EVP_md5", "MD5"),
                                            Map.entry("EVP_sha1", "SHA1"),
                                            Map.entry("EVP_sha224", "SHA2-224"),
                                            Map.entry("EVP_sha256", "SHA2-256"),
                                            Map.entry("EVP_sha384", "SHA2-384"),
                                            Map.entry("EVP_sha512", "SHA2-512"),
                                            Map.entry("EVP_ripemd160", "RIPEMD-160"),
                                            Map.entry("EVP_whirlpool", "WHIRLPOOL"),
                                            Map.entry("EVP_blake2b512", "BLAKE2B-512"),
                                            Map.entry("EVP_blake2s256", "BLAKE2S-256")))
                                    .stream(),
                            Stream.of(GET_DIGESTBYNAME))
                    .toList();
        }
    }

    /** The digest functions that 1.1.1 added: SHA-512/t, SHA-3, SHAKE and SM3. */
    @LibraryVersions(library = "openssl", since = "1.1.1", note = "added in 1.1.1")
    static final class Since111 extends DetectionRuleSet<AstNode> {

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return digestFunctions(
                    Map.ofEntries(
                            Map.entry("EVP_sha512_224", "SHA2-512/224"),
                            Map.entry("EVP_sha512_256", "SHA2-512/256"),
                            Map.entry("EVP_sha3_224", "SHA3-224"),
                            Map.entry("EVP_sha3_256", "SHA3-256"),
                            Map.entry("EVP_sha3_384", "SHA3-384"),
                            Map.entry("EVP_sha3_512", "SHA3-512"),
                            Map.entry("EVP_shake128", "SHAKE-128"),
                            Map.entry("EVP_shake256", "SHAKE-256"),
                            Map.entry("EVP_sm3", "SM3")));
        }
    }

    /** The provider API of 3.0, which selects a digest by name. */
    @LibraryVersions(library = "openssl", since = "3.0", note = "added in 3.0")
    static final class Since30 extends DetectionRuleSet<AstNode> {

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return List.of(MD_FETCH, Q_DIGEST);
        }
    }

    // const EVP_MD *EVP_get_digestbyname(const char *name)
    private static final IDetectionRule<AstNode> GET_DIGESTBYNAME =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("EVP_get_digestbyname")
                    .withMethodParameter(MethodMatcher.ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    // EVP_MD *EVP_MD_fetch(OSSL_LIB_CTX *ctx, const char *algorithm, const char *properties)
    private static final IDetectionRule<AstNode> MD_FETCH =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("EVP_MD_fetch")
                    .withMethodParameter(MethodMatcher.ANY)
                    .withMethodParameter(MethodMatcher.ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .withMethodParameter(MethodMatcher.ANY)
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    // int EVP_Q_digest(OSSL_LIB_CTX *libctx, const char *name, const char *propq,
    //                  const void *data, size_t datalen, unsigned char *md, size_t *mdlen)
    private static final IDetectionRule<AstNode> Q_DIGEST =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("EVP_Q_digest")
                    .withMethodParameter(MethodMatcher.ANY)
                    .withMethodParameter(MethodMatcher.ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .withMethodParameter(MethodMatcher.ANY)
                    .withMethodParameter(MethodMatcher.ANY)
                    .withMethodParameter(MethodMatcher.ANY)
                    .withMethodParameter(MethodMatcher.ANY)
                    .withMethodParameter(MethodMatcher.ANY)
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    /**
     * One rule per {@code const EVP_MD *EVP_<name>(void)} function, which detects the call with the
     * name {@code EVP_MD_fetch} accepts for its digest as the action.
     */
    @Nonnull
    private static List<IDetectionRule<AstNode>> digestFunctions(
            @Nonnull Map<String, String> digestByFunction) {
        return digestByFunction.entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .map(entry ->
                        new DetectionRuleBuilder<AstNode>()
                                .createDetectionRule()
                                .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                                .forMethods(entry.getKey())
                                .shouldBeDetectedAs(new ValueActionFactory<>(entry.getValue()))
                                .withoutParameters()
                                .buildForContext(new DigestContext())
                                .withoutDependingDetectionRules())
                .toList();
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<AstNode>> buildRules() {
        return Stream.of(Since110.class, Since111.class, Since30.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
