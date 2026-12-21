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
package com.ibm.engine.rule;

import com.ibm.engine.language.ILanguageTranslation;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.factory.IActionFactory;
import com.ibm.engine.model.factory.IValueFactory;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import javax.annotation.Nonnull;

/**
 * Language-independent rule declaration. Named method parameter declarations currently require
 * Python or C# language support; other languages reject them when creating the detection store.
 */
public interface IDetectionRule<T> {
    boolean is(@Nonnull Class<? extends IDetectionRule> kind);

    /**
     * Whether this rule declares a required or optional named parameter. Method-only rules return
     * false; parameter-bearing implementations override this default.
     */
    default boolean hasNamedMethodParameters() {
        return false;
    }

    /**
     * The index of the parameter declared with {@link ParametersFactoryBuilder#asReceiver()}. Empty
     * means the language adapter decides where a call receives the parent rule's object, as it does
     * for every rule that declares none.
     */
    @Nonnull
    default Optional<Integer> receiverIndex() {
        return Optional.empty();
    }

    boolean match(@Nonnull T expression, @Nonnull ILanguageTranslation<T> translation);

    boolean shouldMatchExactTypes();

    @Nonnull
    DetectionContext detectionValueContext();

    @Nonnull
    List<IDetectionRule<T>> nextDetectionRules();

    interface IDetectionRuleBuilder<T> {
        @Nonnull
        TypeBuilder<T> createDetectionRule();
    }

    interface TypeBuilder<T> {
        @Nonnull
        NameBuilder<T> forObjectTypes(@Nonnull String... types);

        @Nonnull
        NameBuilder<T> forObjectExactTypes(@Nonnull String... types);
    }

    interface NameBuilder<T> {
        @Nonnull
        ActionDetectionBuilder<T> forMethods(@Nonnull String... names);

        @Nonnull
        ActionDetectionBuilder<T> forConstructor();
    }

    interface ActionDetectionBuilder<T> {
        @Nonnull
        ParametersTypeBuilder<T> shouldBeDetectedAs(@Nonnull IActionFactory<T> actionFactory);

        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameter(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameterMatchExactType(@Nonnull String type);

        /**
         * Declares a required keyword-aware parameter; currently supported only for Python and C#.
         */
        @Nonnull
        ParametersFactoryBuilder<T> withNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        /**
         * Declares an optional keyword-aware parameter; currently supported only for Python and C#.
         */
        @Nonnull
        ParametersFactoryBuilder<T> withOptionalNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);
    }

    interface ParametersTypeBuilder<T> {
        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameter(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameterMatchExactType(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withOptionalNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        FinalDetectionRuleBuilder<T> withoutParameters();

        @Nonnull
        FinalDetectionRuleBuilder<T> withAnyParameters();
    }

    interface ParametersFactoryBuilder<T> {
        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameter(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameterMatchExactType(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withOptionalNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        PositionBuilder<T> shouldBeDetectedAs(@Nonnull IValueFactory<T> valueFactory);

        @Nonnull
        ParametersFinalDetectionRuleBuilder<T> addDependingDetectionRules(
                @Nonnull List<IDetectionRule<T>> detectionRules);

        /**
         * Selects the part of the bound argument that supplies the dependency. An empty selection
         * skips the dependency. Currently supported by exact Python, Java, Go and C# rules.
         */
        @Nonnull
        ParametersFinalDetectionRuleBuilder<T> addDependingDetectionRules(
                @Nonnull List<IDetectionRule<T>> detectionRules,
                @Nonnull Function<T, Optional<T>> selectArgument);

        /**
         * Declares this parameter as the receiver of the parent rule's object, for a call that is
         * given that object as an argument rather than being called on it. The object comes from
         * the parent's result ({@code withDependingDetectionRules}), as {@code EVP_aes_256_gcm()}
         * is received as the cipher of {@code EVP_EncryptInit_ex(ctx, cipher, impl, key, iv)}, or
         * from the parent's argument ({@code addDependingDetectionRules}), as the context of {@code
         * SHA256_Init(&c)} is received by {@code SHA256_Final(md, &c)}. The call then matches only
         * if this argument is the object, not where the language adapter otherwise expects it.
         *
         * <p>At most one parameter of a rule can be the receiver. A rule that declares none keeps
         * the adapter's behavior. C/C++ and Go support receiver parameters; other languages reject
         * the rule when creating the detection store.
         *
         * @throws IllegalStateException if another parameter of the rule is already the receiver
         */
        @Nonnull
        ParametersFinalDetectionRuleBuilder<T> asReceiver();

        @Nonnull
        InvokedObjectDependingDetectionRules<T> buildForContext(
                @Nonnull DetectionContext detectionValueContext);
    }

    interface PositionBuilder<T> {
        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameter(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameterMatchExactType(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withOptionalNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        ParametersDependingRulesBuilder<T> asChildOfParameterWithId(int id);

        @Nonnull
        ParametersFinalDetectionRuleBuilder<T> addDependingDetectionRules(
                @Nonnull List<IDetectionRule<T>> detectionRules);

        @Nonnull
        InvokedObjectDependingDetectionRules<T> buildForContext(
                @Nonnull DetectionContext detectionValueContext);
    }

    interface ParametersDependingRulesBuilder<T> {
        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameter(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameterMatchExactType(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withOptionalNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        ParametersFinalDetectionRuleBuilder<T> addDependingDetectionRules(
                @Nonnull List<IDetectionRule<T>> detectionRules);

        @Nonnull
        InvokedObjectDependingDetectionRules<T> buildForContext(
                @Nonnull DetectionContext detectionValueContext);
    }

    interface ParametersFinalDetectionRuleBuilder<T> {
        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameter(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withMethodParameterMatchExactType(@Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        ParametersFactoryBuilder<T> withOptionalNamedMethodParameter(
                @Nonnull String name, @Nonnull String type);

        @Nonnull
        InvokedObjectDependingDetectionRules<T> buildForContext(
                @Nonnull DetectionContext detectionValueContext);
    }

    interface FinalDetectionRuleBuilder<T> {
        @Nonnull
        InvokedObjectDependingDetectionRules<T> buildForContext(
                @Nonnull DetectionContext detectionValueContext);
    }

    interface InvokedObjectDependingDetectionRules<T> {
        @Nonnull
        IDetectionRule<T> withDependingDetectionRules(
                @Nonnull List<IDetectionRule<T>> detectionRules);

        @Nonnull
        IDetectionRule<T> withoutDependingDetectionRules();
    }
}
