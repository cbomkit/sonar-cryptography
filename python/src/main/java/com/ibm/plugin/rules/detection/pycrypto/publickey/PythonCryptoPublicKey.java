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
package com.ibm.plugin.rules.detection.pycrypto.publickey;

import com.ibm.engine.model.KeyAction;
import com.ibm.engine.model.context.PublicKeyContext;
import com.ibm.engine.model.factory.KeyActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

final class PythonCryptoPublicKey {
    private PythonCryptoPublicKey() {}

    /** public_key() is an instance method on the result of a key constructor or factory. */
    @Nonnull
    static IDetectionRule<Tree> fromKey(
            @Nonnull String module, @Nonnull String keyClass, @Nonnull String algorithm) {
        List<String> factories =
                List.of(keyClass, "generate", "construct", "import_key", "importKey");
        String[] producers =
                Stream.of("Crypto", "Cryptodome")
                        .flatMap(pkg ->
                                factories.stream()
                                        .map(name -> pkg + ".PublicKey." + module + "." + name))
                        .toArray(String[]::new);
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(producers)
                .forMethods("public_key")
                .shouldBeDetectedAs(new KeyActionFactory<>(KeyAction.Action.PUBLIC_KEY_GENERATION))
                .withoutParameters()
                .buildForContext(new PublicKeyContext(Map.of("algorithm", algorithm)))
                .withoutDependingDetectionRules();
    }
}
