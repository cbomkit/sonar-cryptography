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
package com.ibm.engine.model.factory;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.Size;
import com.ibm.engine.utils.Utils;
import java.util.Optional;
import java.util.function.BiFunction;
import javax.annotation.Nonnull;

public abstract class SizeFactory<T> implements IValueFactory<T> {
    @Nonnull private final Size.UnitType interpretAsUnitType;

    protected SizeFactory() {
        this.interpretAsUnitType = Size.UnitType.BYTE;
    }

    protected SizeFactory(@Nonnull Size.UnitType interpretAsUnitType) {
        this.interpretAsUnitType = interpretAsUnitType;
    }

    /**
     * Converts an explicit integer length in the configured unit. Use this for numeric parameters
     * that allow zero, such as an RSA-PSS salt length. A symbolic name has no numeric length.
     */
    @Nonnull
    public Optional<IValue<T>> fromNonNegativeInteger(@Nonnull ResolvedValue<Object, T> value) {
        // Only accept lengths whose bit representation fits in the size model.
        if (!(value.value() instanceof Integer length)
                || length < 0
                || (interpretAsUnitType == Size.UnitType.BYTE
                        && length > Integer.MAX_VALUE / Byte.SIZE)) {
            return Optional.empty();
        }

        // Preserve the concrete factory's size type, configured unit and source location.
        return apply(value);
    }

    /** Converts an explicit integer length for parameters that require a size greater than zero. */
    @Nonnull
    public Optional<IValue<T>> fromPositiveInteger(@Nonnull ResolvedValue<Object, T> value) {
        return Integer.valueOf(0).equals(value.value())
                ? Optional.empty()
                : fromNonNegativeInteger(value);
    }

    @Nonnull
    protected Optional<IValue<T>> apply(
            @Nonnull ResolvedValue<Object, T> objectTResolvedValue,
            @Nonnull BiFunction<Integer, T, IValue<T>> createSize) {
        // A negative length can wrap to zero or a positive value during byte-to-bit conversion.
        if (objectTResolvedValue.value() instanceof Integer length && length < 0) {
            return Optional.empty();
        }

        // Convert the resolved size using the unit declared by the rule.
        return switch (this.interpretAsUnitType) {
            case BYTE ->
                    Utils.byteSizeValueToBitSizeInteger(objectTResolvedValue)
                            .map(value -> createSize.apply(value, objectTResolvedValue.tree()));
            case BIT ->
                    Utils.bitSizeValueToBitSizeInteger(objectTResolvedValue)
                            .map(value -> createSize.apply(value, objectTResolvedValue.tree()));
            case PRIME_P ->
                    Utils.bigIntegerValueToBitSizeInteger(objectTResolvedValue)
                            .map(value -> createSize.apply(value, objectTResolvedValue.tree()));
        };
    }
}
