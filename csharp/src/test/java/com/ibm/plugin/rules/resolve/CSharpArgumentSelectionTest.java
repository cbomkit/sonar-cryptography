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
package com.ibm.plugin.rules.resolve;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.engine.language.csharp.CSharpScanContext;
import com.ibm.engine.language.csharp.CSharpSymbol;
import com.ibm.engine.language.csharp.tree.CSharpMethodInvocationTree;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.KeyContext;
import com.ibm.engine.model.factory.CurveFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.CSharpVerifier;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

/** A C# rule can choose which part of its bound argument supplies a dependency. */
class CSharpArgumentSelectionTest extends TestBase {
    /** Selects the curve passed to {@code Curves.Wrap(name, curve)}, and nothing otherwise. */
    private static final Function<CSharpTree, Optional<CSharpTree>> CURVE_OF_WRAP =
            argument ->
                    argument instanceof CSharpMethodInvocationTree call
                                    && "Curves".equals(call.getObjectTypeName())
                                    && "Wrap".equals(call.getMethodName())
                                    && call.getArguments().size() == 2
                            ? Optional.of(call.getArguments().get(1).value())
                            : Optional.empty();

    private static final IDetectionRule<CSharpTree> CURVE =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectTypes("ECCurve")
                    .forMethods("CreateFromFriendlyName")
                    .withMethodParameter(MethodMatcher.ANY)
                    .shouldBeDetectedAs(new CurveFactory<>())
                    .buildForContext(new KeyContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<CSharpTree> CREATE =
            new DetectionRuleBuilder<CSharpTree>()
                    .createDetectionRule()
                    .forObjectExactTypes("ECDsa")
                    .forMethods("Create")
                    .shouldBeDetectedAs(new ValueActionFactory<>("ECDSA"))
                    .withOptionalNamedMethodParameter("curve", MethodMatcher.ANY)
                    .addDependingDetectionRules(List.of(CURVE), CURVE_OF_WRAP)
                    .buildForContext(new KeyContext())
                    .withoutDependingDetectionRules();

    private final List<String> curves = new ArrayList<>();

    CSharpArgumentSelectionTest() {
        super(List.of(CREATE));
    }

    @Test
    void followsOnlyTheSelectedPartOfTheArgument() throws Exception {
        CSharpVerifier.verify("rules/resolve/CSharpArgumentSelectionTestFile.cs", this);
        // In source order: the two selected wrappers, then three calls that select nothing.
        assertThat(curves).containsExactly("secp256k1", "secp384r1", null, null, null);
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull
                    DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>
                            detectionStore,
            @Nonnull List<INode> nodes) {
        // A skipped dependency leaves no child store, rather than an empty one.
        final List<DetectionStore<CSharpCheck, CSharpTree, CSharpSymbol, CSharpScanContext>>
                selected = detectionStore.getChildrenForParameterWithId(0).orElse(List.of());
        assertThat(selected).hasSizeLessThanOrEqualTo(1);
        final List<IValue<CSharpTree>> values =
                selected.stream().flatMap(child -> child.getDetectionValues().stream()).toList();
        assertThat(values).hasSizeLessThanOrEqualTo(1);
        curves.add(values.isEmpty() ? null : values.getFirst().asString());
    }
}
