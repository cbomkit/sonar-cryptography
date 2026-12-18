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
package com.ibm.plugin.rules.detection.dotnet;

import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.model.SignatureAction;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.SignatureActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;

/** Receiver rules shared by MLDsa and SlhDsa. Each call selects its own pre-hash digest. */
@SuppressWarnings("java:S1192")
@LibraryVersions(library = "dotnet", platform = true, note = "every release")
public final class DotNetPreHash extends DetectionRuleSet<CSharpTree> {

    // HashAlgorithmName.SHA512.Name returns the name of the selected static member.
    private static final IDetectionRule<CSharpTree> HASH_ALGORITHM_NAME =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectTypes("HashAlgorithmName")
                    .forMethods("get_Name")
                    .withNamedMethodParameter("this", "HashAlgorithmName")
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .buildForContext(new DigestContext(Map.of("kind", "HASH_ALGORITHM_NAME")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<CSharpTree> MAP_NAME_TO_OID =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectTypes("CryptoConfig")
                    .forMethods("MapNameToOID")
                    .withNamedMethodParameter("name", "string")
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .addDependingDetectionRules(List.of(HASH_ALGORITHM_NAME))
                    .buildForContext(new DigestContext(Map.of("kind", "HASH_ALGORITHM_NAME")))
                    .withoutDependingDetectionRules();

    // The Span overload inserts destination before the OID, the only string argument.
    private static final IDetectionRule<CSharpTree> SIGN =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectTypes(MethodMatcher.ANY)
                    .forMethods("SignPreHash")
                    .shouldBeDetectedAs(new SignatureActionFactory<>(SignatureAction.Action.SIGN))
                    .withNamedMethodParameter("hash", MethodMatcher.ANY)
                    .withNamedMethodParameter("hashAlgorithmOid", "string")
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .addDependingDetectionRules(List.of(MAP_NAME_TO_OID))
                    .withOptionalNamedMethodParameter("destination", "Span")
                    .withOptionalNamedMethodParameter("context", MethodMatcher.ANY)
                    .buildForContext(
                            new SignatureContext(
                                    Map.of("kind", "PRE_HASH", "collectCalls", "true")))
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<CSharpTree> VERIFY =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectTypes(MethodMatcher.ANY)
                    .forMethods("VerifyPreHash")
                    .shouldBeDetectedAs(new SignatureActionFactory<>(SignatureAction.Action.VERIFY))
                    .withNamedMethodParameter("hash", MethodMatcher.ANY)
                    .withNamedMethodParameter("signature", MethodMatcher.ANY)
                    .withNamedMethodParameter("hashAlgorithmOid", "string")
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .asChildOfParameterWithId(-1)
                    .addDependingDetectionRules(List.of(MAP_NAME_TO_OID))
                    .withOptionalNamedMethodParameter("context", MethodMatcher.ANY)
                    .buildForContext(
                            new SignatureContext(
                                    Map.of("kind", "PRE_HASH", "collectCalls", "true")))
                    .withoutDependingDetectionRules();

    @Nonnull
    @Override
    protected List<IDetectionRule<CSharpTree>> buildRules() {
        return List.of(SIGN, VERIFY);
    }
}
