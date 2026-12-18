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
import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.sonar.cxx.sslr.api.AstNode;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.annotation.Nonnull;

/**
 * Detection rules for the symmetric ciphers of OpenSSL's EVP API: the functions that return a
 * cipher, such as {@code EVP_aes_256_gcm()}, and the functions that select one by name, {@code
 * EVP_CIPHER_fetch} and {@code EVP_get_cipherbyname}.
 *
 * <p>A cipher function names its cipher, so its rule detects the call itself, with the function as
 * the action, which the translator maps with {@link OpenSslCipherMapper}. {@code
 * EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), NULL, key, iv)} is therefore reported where the cipher
 * is created, as {@code EVP_aes_256_gcm()}.
 *
 * <p>{@code evp.h} names the CFB ciphers of the full block with macros, such as {@code
 * EVP_aes_256_cfb} for {@code EVP_aes_256_cfb128} and {@code EVP_des_cfb} for {@code
 * EVP_des_cfb64}. The scan does not read the header, so it sees the name of the macro, which has a
 * rule of its own.
 *
 * <p>{@code EVP_enc_null} has no rule, as it encrypts nothing. {@code
 * EVP_get_cipherbynid(NID_aes_256_gcm)} and {@code EVP_get_cipherbyobj} are macros in {@code evp.h}
 * that the scan does not read, so they are not detected.
 */
@LibraryVersions(library = "openssl", note = "every release")
public final class OpenSslEvpCipher extends DetectionRuleSet<AstNode> {

    /** The cipher functions 1.1.1 added: ARIA and SM4. */
    private static final Pattern ADDED_IN_111 = Pattern.compile("EVP_(aria|sm4)_.*");

    /**
     * The macros of {@code evp.h} that name a CFB cipher of the full block, with the function each
     * stands for.
     */
    private static final Map<String, String> CFB_MACROS = cfbMacros();

    /** The cipher functions and the lookup by name that {@code libcrypto.num} lists in 1.1.0. */
    @LibraryVersions(library = "openssl", since = "1.1.0", note = "listed in 1.1.0")
    static final class Since110 extends DetectionRuleSet<AstNode> {

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return Stream.concat(cipherFunctions(false).stream(), Stream.of(GET_CIPHERBYNAME))
                    .toList();
        }
    }

    /** The cipher functions that 1.1.1 added: ARIA and SM4. */
    @LibraryVersions(library = "openssl", since = "1.1.1", note = "added in 1.1.1")
    static final class Since111 extends DetectionRuleSet<AstNode> {

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return cipherFunctions(true);
        }
    }

    /** The provider API of 3.0, which selects a cipher by name. */
    @LibraryVersions(library = "openssl", since = "3.0", note = "added in 3.0")
    static final class Since30 extends DetectionRuleSet<AstNode> {

        @Nonnull
        @Override
        protected List<IDetectionRule<AstNode>> buildRules() {
            return List.of(CIPHER_FETCH);
        }
    }

    /** The kind of a cipher {@code EVP_CIPHER_fetch} selects by name. */
    public static final String FETCH = "FETCH";

    /** The kind of a cipher {@code EVP_get_cipherbyname} looks up, which accepts fewer names. */
    public static final String BY_NAME = "BY_NAME";

    /** The property of the context that tells the translator how a name selects the cipher. */
    public static final String SELECTION = "selection";

    // const EVP_CIPHER *EVP_get_cipherbyname(const char *name)
    private static final IDetectionRule<AstNode> GET_CIPHERBYNAME =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("EVP_get_cipherbyname")
                    .withMethodParameter(MethodMatcher.ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .buildForContext(new CipherContext(Map.of(SELECTION, BY_NAME)))
                    .withoutDependingDetectionRules();

    // EVP_CIPHER *EVP_CIPHER_fetch(OSSL_LIB_CTX *ctx, const char *algorithm,
    //                              const char *properties)
    private static final IDetectionRule<AstNode> CIPHER_FETCH =
            new DetectionRuleBuilder<AstNode>()
                    .createDetectionRule()
                    .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                    .forMethods("EVP_CIPHER_fetch")
                    .withMethodParameter(MethodMatcher.ANY)
                    .withMethodParameter(MethodMatcher.ANY)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .withMethodParameter(MethodMatcher.ANY)
                    .buildForContext(new CipherContext(Map.of(SELECTION, FETCH)))
                    .withoutDependingDetectionRules();

    /**
     * One rule per {@code const EVP_CIPHER *EVP_<name>(void)} function, and per macro that stands
     * for one, which detects the call with the function it stands for as the action.
     */
    @Nonnull
    private static List<IDetectionRule<AstNode>> cipherFunctions(boolean addedIn111) {
        final Stream<Map.Entry<String, String>> functions =
                OpenSslCipherMapper.functions().stream().map(f -> Map.entry(f, f));
        return Stream.concat(functions, CFB_MACROS.entrySet().stream())
                .filter(entry -> ADDED_IN_111.matcher(entry.getKey()).matches() == addedIn111)
                .sorted(Map.Entry.comparingByKey())
                .map(entry ->
                        new DetectionRuleBuilder<AstNode>()
                                .createDetectionRule()
                                .forObjectTypes(CxxLanguageTranslation.GLOBAL_SCOPE)
                                .forMethods(entry.getKey())
                                .shouldBeDetectedAs(new ValueActionFactory<>(entry.getValue()))
                                .withoutParameters()
                                .buildForContext(new CipherContext())
                                .withoutDependingDetectionRules())
                .toList();
    }

    @Nonnull
    private static Map<String, String> cfbMacros() {
        final Map<String, String> macros = new TreeMap<>();
        for (String function : OpenSslCipherMapper.functions()) {
            final String lower = function.toLowerCase(Locale.ROOT);
            if (lower.endsWith("_cfb64") || lower.endsWith("_cfb128")) {
                macros.put(function.substring(0, function.lastIndexOf("_cfb") + 4), function);
            }
        }
        return Collections.unmodifiableMap(macros);
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<AstNode>> buildRules() {
        return Stream.of(Since110.class, Since111.class, Since30.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
