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
package com.ibm.plugin.rules.detection.gocrypto;

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.go.api.Tree;

/**
 * Detection rules for SHA-3 in Go's golang.org/x/crypto/sha3 package and, since Go 1.24, the
 * standard library's crypto/sha3. Both name these functions alike.
 *
 * <p>Detects usage of:
 *
 * <ul>
 *   <li>sha3.New224() - SHA3-224 hash
 *   <li>sha3.New256() - SHA3-256 hash
 *   <li>sha3.New384() - SHA3-384 hash
 *   <li>sha3.New512() - SHA3-512 hash
 *   <li>sha3.Sum224() - Direct SHA3-224 hash computation
 *   <li>sha3.Sum256() - Direct SHA3-256 hash computation
 *   <li>sha3.Sum384() - Direct SHA3-384 hash computation
 *   <li>sha3.Sum512() - Direct SHA3-512 hash computation
 *   <li>sha3.NewShake128() - SHAKE128 extendable output function (golang.org/x/crypto)
 *   <li>sha3.NewShake256() - SHAKE256 extendable output function (golang.org/x/crypto)
 * </ul>
 */
@SuppressWarnings("java:S1192")
public final class GoCryptoSHA3 extends DetectionRuleSet<Tree> {

    private static final String X_CRYPTO = "golang.org/x/crypto/sha3";
    private static final String STDLIB = "crypto/sha3";

    @Nonnull
    private static List<IDetectionRule<Tree>> hashes(@Nonnull String sha3Package) {
        return List.of(
                newHash(sha3Package, "New224", "SHA3-224"),
                newHash(sha3Package, "New256", "SHA3-256"),
                newHash(sha3Package, "New384", "SHA3-384"),
                newHash(sha3Package, "New512", "SHA3-512"),
                sum(sha3Package, "Sum224", "SHA3-224"),
                sum(sha3Package, "Sum256", "SHA3-256"),
                sum(sha3Package, "Sum384", "SHA3-384"),
                sum(sha3Package, "Sum512", "SHA3-512"));
    }

    // sha3.New256() returns a new SHA3-256 hash
    @Nonnull
    private static IDetectionRule<Tree> newHash(
            @Nonnull String sha3Package, @Nonnull String function, @Nonnull String algorithm) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(sha3Package)
                .forMethods(function)
                .shouldBeDetectedAs(new ValueActionFactory<>(algorithm))
                .withoutParameters()
                .buildForContext(new DigestContext())
                .inBundle(() -> "GoCrypto")
                .withoutDependingDetectionRules();
    }

    // sha3.Sum256(data []byte) [32]byte - computes a SHA3-256 hash
    @Nonnull
    private static IDetectionRule<Tree> sum(
            @Nonnull String sha3Package, @Nonnull String function, @Nonnull String algorithm) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(sha3Package)
                .forMethods(function)
                .shouldBeDetectedAs(new ValueActionFactory<>(algorithm))
                .withMethodParameter("*")
                .buildForContext(new DigestContext())
                .inBundle(() -> "GoCrypto")
                .withoutDependingDetectionRules();
    }

    // sha3.NewShake128() returns a new SHAKE128 variable-output-length hash
    private static final IDetectionRule<Tree> NEW_SHAKE_128 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(X_CRYPTO)
                    .forMethods("NewShake128")
                    .shouldBeDetectedAs(new ValueActionFactory<>("SHAKE128"))
                    .withoutParameters()
                    .buildForContext(new DigestContext())
                    .inBundle(() -> "GoCrypto")
                    .withoutDependingDetectionRules();

    // sha3.NewShake256() returns a new SHAKE256 variable-output-length hash
    private static final IDetectionRule<Tree> NEW_SHAKE_256 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(X_CRYPTO)
                    .forMethods("NewShake256")
                    .shouldBeDetectedAs(new ValueActionFactory<>("SHAKE256"))
                    .withoutParameters()
                    .buildForContext(new DigestContext())
                    .inBundle(() -> "GoCrypto")
                    .withoutDependingDetectionRules();

    @LibraryVersions(library = "golang.org/x/crypto", note = "every release")
    static final class XCrypto extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return Stream.concat(hashes(X_CRYPTO).stream(), Stream.of(NEW_SHAKE_128, NEW_SHAKE_256))
                    .toList();
        }
    }

    static final class Platform extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return hashes(STDLIB);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(XCrypto.class, Platform.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
