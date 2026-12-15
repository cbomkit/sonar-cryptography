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
package com.ibm.plugin.rules.detection.pycrypto.hash;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.language.python.PythonNamedArgumentBinder;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.IActionFactory;
import com.ibm.engine.model.factory.ParameterIdentifierFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Tree;

@SuppressWarnings("java:S1192")
@LibraryVersions(library = "pycryptodome", note = "every release")
public final class PythonCryptoHash extends DetectionRuleSet<Tree> {

    private PythonCryptoHash() {
        // private
    }

    // SHA512.new(data) existed from the start. Only calls passing truncate use the 3.6 API.
    // Dispatch by argument presence so an unfiltered scan reports exactly one finding per call.
    @Nonnull
    private static IActionFactory<Tree> sha512Action(boolean withTruncate) {
        return tree -> {
            if (!(tree instanceof CallExpression call)) {
                return Optional.empty();
            }
            boolean hasTruncate =
                    PythonNamedArgumentBinder.findArgumentByKeyword("truncate", 1, call.arguments())
                            .isPresent();
            return hasTruncate == withTruncate
                    ? Optional.of(new ValueAction<>("SHA512", tree))
                    : Optional.empty();
        };
    }

    private static final IDetectionRule<Tree> SHA512 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Hash.SHA512", "Cryptodome.Hash.SHA512")
                    .forMethods("new")
                    .shouldBeDetectedAs(sha512Action(false))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA512_WITH_TRUNCATE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Hash.SHA512", "Cryptodome.Hash.SHA512")
                    .forMethods("new")
                    .shouldBeDetectedAs(sha512Action(true))
                    .withOptionalNamedMethodParameter("data", ANY)
                    .withOptionalNamedMethodParameter("truncate", "str")
                    .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new DigestContext(Map.of("preHash", "SHA512")))
                    .withoutDependingDetectionRules();

    @Nonnull
    private static List<IDetectionRule<Tree>> hashes(@Nonnull String... names) {
        return Stream.of(names)
                .map(hash ->
                        new DetectionRuleBuilder<Tree>()
                                .createDetectionRule()
                                .forObjectExactTypes(
                                        "Crypto.Hash." + hash, "Cryptodome.Hash." + hash)
                                .forMethods("new")
                                .shouldBeDetectedAs(new ValueActionFactory<>(hash))
                                .withAnyParameters()
                                .buildForContext(new DigestContext())
                                .withoutDependingDetectionRules())
                .toList();
    }

    @LibraryVersions(library = "pycryptodome", note = "every release")
    static final class AllReleases extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.concat(
                            Stream.of(SHA512),
                            hashes(
                                    "MD2",
                                    "MD4",
                                    "MD5",
                                    "SHA1",
                                    "SHA224",
                                    "SHA256",
                                    "SHA384",
                                    "SHA3_224",
                                    "SHA3_256",
                                    "SHA3_384",
                                    "SHA3_512",
                                    "RIPEMD160")
                                    .stream())
                    .toList();
        }
    }

    @LibraryVersions(library = "pycryptodome", since = "3.2", note = "added BLAKE2b and BLAKE2s")
    static final class Since32 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return hashes("BLAKE2b", "BLAKE2s");
        }
    }

    @LibraryVersions(library = "pycryptodome", since = "3.3", note = "added Keccak and SHAKE")
    static final class Since33 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return hashes("keccak", "SHAKE128", "SHAKE256");
        }
    }

    @LibraryVersions(
            library = "pycryptodome",
            since = "3.6.0",
            note = "added SHA512.new(truncate=...)")
    static final class Since36 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(SHA512_WITH_TRUNCATE);
        }
    }

    @LibraryVersions(library = "pycryptodome", since = "3.11.0", note = "added cSHAKE")
    static final class Since311 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return hashes("cSHAKE128", "cSHAKE256");
        }
    }

    @LibraryVersions(
            library = "pycryptodome",
            since = "3.12.0",
            note = "added TupleHash and KangarooTwelve")
    static final class Since312 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return hashes("TupleHash128", "TupleHash256", "KangarooTwelve");
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        AllReleases.class,
                        Since32.class,
                        Since33.class,
                        Since36.class,
                        Since311.class,
                        Since312.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
