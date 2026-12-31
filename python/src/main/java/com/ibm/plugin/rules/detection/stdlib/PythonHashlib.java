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

    private static final String HASHLIB = "hashlib";

    private static final IDetectionRule<Tree> MD5 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("md5")
                    .shouldBeDetectedAs(new ValueActionFactory<>("md5"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA1 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha1")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha1"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA224 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha224")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha224"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA256 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha256")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha256"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA384 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha384")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha384"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA512 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha512")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha512"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    // Only the name argument selects the digest. The data can contain arbitrary bytes.
    private static final IDetectionRule<Tree> NEW =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("new")
                    .withNamedMethodParameter("name", "str")
                    .shouldBeDetectedAs(new ParameterIdentifierFactory<>())
                    .buildForContext(new DigestContext(Map.of("kind", HASHLIB)))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA3_224 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha3_224")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha3_224"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA3_256 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha3_256")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha3_256"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA3_384 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha3_384")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha3_384"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHA3_512 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("sha3_512")
                    .shouldBeDetectedAs(new ValueActionFactory<>("sha3_512"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHAKE_128 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("shake_128")
                    .shouldBeDetectedAs(new ValueActionFactory<>("shake_128"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SHAKE_256 =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("shake_256")
                    .shouldBeDetectedAs(new ValueActionFactory<>("shake_256"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> BLAKE2B =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("blake2b")
                    .shouldBeDetectedAs(new ValueActionFactory<>("blake2b"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> BLAKE2S =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(HASHLIB)
                    .forMethods("blake2s")
                    .shouldBeDetectedAs(new ValueActionFactory<>("blake2s"))
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    @LibraryVersions(
            library = "python",
            platform = true,
            since = "3.6",
            note = "added SHA-3, SHAKE and BLAKE2")
    static final class Since36 extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(
                    SHA3_224, SHA3_256, SHA3_384, SHA3_512, SHAKE_128, SHAKE_256, BLAKE2B, BLAKE2S);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.concat(
                        Stream.of(MD5, SHA1, SHA224, SHA256, SHA384, SHA512, NEW),
                        RuleSets.rulesOf(Since36.class).stream())
                .toList();
    }
}
