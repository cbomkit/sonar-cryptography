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

import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class Parameter<T> {
    @Nonnull protected final List<IDetectionRule<T>> detectionRules;
    @Nonnull private final Class<? extends Parameter> type;
    @Nonnull protected final String parameterType;
    protected boolean shouldMatchExactTypes;
    protected final int index;

    @Nullable private final String keywordName;
    private final boolean keywordOptional;
    @Nullable private final Function<T, Optional<T>> argumentSelector;
    private final boolean receivesFollowedObject;

    protected Parameter(
            @Nonnull Class<? extends Parameter> type,
            @Nonnull String parameterType,
            int index,
            boolean shouldMatchExactTypes,
            @Nonnull List<IDetectionRule<T>> detectionRules,
            @Nullable String keywordName,
            boolean keywordOptional) {
        this(
                type,
                parameterType,
                index,
                shouldMatchExactTypes,
                detectionRules,
                keywordName,
                keywordOptional,
                null,
                false);
    }

    private Parameter(
            @Nonnull Class<? extends Parameter> type,
            @Nonnull String parameterType,
            int index,
            boolean shouldMatchExactTypes,
            @Nonnull List<IDetectionRule<T>> detectionRules,
            @Nullable String keywordName,
            boolean keywordOptional,
            @Nullable Function<T, Optional<T>> argumentSelector,
            boolean receivesFollowedObject) {
        this.type = type;
        this.parameterType = parameterType;
        this.index = index;
        this.shouldMatchExactTypes = shouldMatchExactTypes;
        this.detectionRules = detectionRules;
        this.keywordName = keywordName;
        this.keywordOptional = keywordOptional;
        this.argumentSelector = argumentSelector;
        this.receivesFollowedObject = receivesFollowedObject;
    }

    public Parameter(
            @Nonnull String parameterType,
            int index,
            boolean shouldMatchExactTypes,
            @Nonnull List<IDetectionRule<T>> detectionRules) {
        this(parameterType, index, shouldMatchExactTypes, detectionRules, null, false);
    }

    public Parameter(
            @Nonnull String parameterType,
            int index,
            boolean shouldMatchExactTypes,
            @Nonnull List<IDetectionRule<T>> detectionRules,
            @Nullable String keywordName,
            boolean keywordOptional) {
        this(
                Parameter.class,
                parameterType,
                index,
                shouldMatchExactTypes,
                detectionRules,
                keywordName,
                keywordOptional);
    }

    public Parameter(
            @Nonnull String parameterType,
            int index,
            boolean shouldMatchExactTypes,
            @Nonnull List<IDetectionRule<T>> detectionRules,
            @Nullable String keywordName,
            boolean keywordOptional,
            @Nonnull Function<T, Optional<T>> selectArgument) {
        this(
                Parameter.class,
                parameterType,
                index,
                shouldMatchExactTypes,
                detectionRules,
                keywordName,
                keywordOptional,
                selectArgument,
                false);
    }

    /** A parameter that receives the object a parent rule follows into the call. */
    public Parameter(
            @Nonnull String parameterType,
            int index,
            boolean shouldMatchExactTypes,
            @Nullable String keywordName,
            boolean keywordOptional,
            boolean receivesFollowedObject) {
        this(
                Parameter.class,
                parameterType,
                index,
                shouldMatchExactTypes,
                List.of(),
                keywordName,
                keywordOptional,
                null,
                receivesFollowedObject);
    }

    public boolean hasArgumentSelector() {
        return argumentSelector != null;
    }

    @Nonnull
    public Optional<T> selectArgument(@Nonnull T argument) {
        return argumentSelector == null ? Optional.of(argument) : argumentSelector.apply(argument);
    }

    public boolean is(@Nonnull Class<? extends Parameter> type) {
        return this.type.equals(type);
    }

    @Nonnull
    public String getParameterType() {
        return parameterType;
    }

    public int getIndex() {
        return index;
    }

    public boolean shouldMatchExactTypes() {
        return shouldMatchExactTypes;
    }

    @Nonnull
    public List<IDetectionRule<T>> getDetectionRules() {
        return detectionRules;
    }

    @Nonnull
    public Optional<String> getKeywordName() {
        return Optional.ofNullable(keywordName);
    }

    public boolean isKeywordOptional() {
        return keywordOptional;
    }

    /** Whether a call is given the object a parent rule follows as this argument. */
    public boolean receivesFollowedObject() {
        return receivesFollowedObject;
    }
}
