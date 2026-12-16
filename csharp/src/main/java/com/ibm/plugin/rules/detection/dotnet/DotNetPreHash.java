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
import com.ibm.engine.language.csharp.CSharpBoundArgumentFactory;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.model.SignatureAction;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import javax.annotation.Nonnull;

/** A pre-hash operation on an MLDsa or SlhDsa key, with the digest OID supplied at this call. */
public final class DotNetPreHash extends SignatureAction<CSharpTree> {
    @Nonnull private final CSharpTree hashAlgorithmOid;

    private DotNetPreHash(
            @Nonnull Action action, @Nonnull CSharpTree call, @Nonnull CSharpTree oid) {
        super(action, call);
        this.hashAlgorithmOid = oid;
    }

    @Nonnull
    public CSharpTree getHashAlgorithmOid() {
        return hashAlgorithmOid;
    }

    @Nonnull
    private static CSharpBoundArgumentFactory operation(@Nonnull Action action) {
        return (call, oid) -> new DotNetPreHash(action, call, oid);
    }

    // The Span overload inserts destination before the OID, the only string argument.
    static final IDetectionRule<CSharpTree> SIGN =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectTypes(MethodMatcher.ANY)
                    .forMethods("SignPreHash")
                    .withNamedMethodParameter("hash", MethodMatcher.ANY)
                    .withNamedMethodParameter("hashAlgorithmOid", "string")
                    .shouldBeDetectedAs(operation(Action.SIGN))
                    .withOptionalNamedMethodParameter("destination", "Span")
                    .withOptionalNamedMethodParameter("context", MethodMatcher.ANY)
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    static final IDetectionRule<CSharpTree> VERIFY =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectTypes(MethodMatcher.ANY)
                    .forMethods("VerifyPreHash")
                    .withNamedMethodParameter("hash", MethodMatcher.ANY)
                    .withNamedMethodParameter("signature", MethodMatcher.ANY)
                    .withNamedMethodParameter("hashAlgorithmOid", "string")
                    .shouldBeDetectedAs(operation(Action.VERIFY))
                    .withOptionalNamedMethodParameter("context", MethodMatcher.ANY)
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();
}
