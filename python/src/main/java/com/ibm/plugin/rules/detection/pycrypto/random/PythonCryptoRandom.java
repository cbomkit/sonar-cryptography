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
package com.ibm.plugin.rules.detection.pycrypto.random;

import com.ibm.engine.model.context.PRNGContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

@SuppressWarnings("java:S1192")
@LibraryVersions(library = "pycryptodome", note = "every release")
public final class PythonCryptoRandom extends DetectionRuleSet<Tree> {

    private PythonCryptoRandom() {
        // private
    }

    private static final IDetectionRule<Tree> RANDOM_GET_BYTES =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Random", "Cryptodome.Random")
                    .forMethods("get_random_bytes")
                    .shouldBeDetectedAs(new ValueActionFactory<>("PRNG"))
                    .withNamedMethodParameter("N", "int")
                    .buildForContext(new PRNGContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> RANDOM_FUNC =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("Crypto.Random.random", "Cryptodome.Random.random")
                    .forMethods(
                            "getrandbits", "randrange", "randint", "choice", "shuffle", "sample")
                    .shouldBeDetectedAs(new ValueActionFactory<>("PRNG"))
                    .withAnyParameters()
                    .buildForContext(new PRNGContext())
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(RANDOM_GET_BYTES, RANDOM_FUNC);
    }
}
