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
package com.ibm.plugin.rules.detection.stdlib;

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ParameterIdentifierFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/** Digest constructors in Python's standard library. */
@LibraryVersions(library = "python", platform = true, since = "2.5", note = "added hashlib")
public final class PythonHashlib extends DetectionRuleSet<Tree> {
    @Nonnull
    private static Stream<IDetectionRule<Tree>> constructors(String... names) {
        return Stream.of(names)
                .map(name ->
                        new DetectionRuleBuilder<Tree>()
                                .createDetectionRule()
                                .forObjectExactTypes("hashlib")
                                .forMethods(name)
                                .shouldBeDetectedAs(new ValueActionFactory<>(name))
                                .withAnyParameters()
                                .buildForContext(new DigestContext())
                                .withoutDependingDetectionRules());
    }

    @LibraryVersions(
            library = "python",
            platform = true,
            since = "3.6",
            note = "added SHA-3, SHAKE and BLAKE2")
    static final class Since36 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return constructors(
                            "sha3_224",
                            "sha3_256",
                            "sha3_384",
                            "sha3_512",
                            "shake_128",
                            "shake_256",
                            "blake2b",
                            "blake2s")
                    .toList();
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        // Only the name argument selects the digest. The data can contain arbitrary bytes.
        IDetectionRule<Tree> byName =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectExactTypes("hashlib")
                        .forMethods("new")
                        .withNamedMethodParameter("name", "str")
                        .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                        .buildForContext(new DigestContext(Map.of("kind", "hashlib")))
                        .withoutDependingDetectionRules();

        // Keep the release of each named constructor on its declaring rule set.
        return Stream.concat(
                        constructors("md5", "sha1", "sha224", "sha256", "sha384", "sha512"),
                        Stream.concat(Stream.of(byName), RuleSets.rulesOf(Since36.class).stream()))
                .toList();
    }
}
