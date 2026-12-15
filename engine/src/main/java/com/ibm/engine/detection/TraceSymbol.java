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
package com.ibm.engine.detection;

import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Carries the language adapter's trace target to dependent rules during live traversal. The adapter
 * chooses how to identify a target and how to recognize it at a use site.
 *
 * @param <S> the adapter's target type, typically a variable symbol. An adapter can also identify
 *     the exact call producing an inline argument, such as {@code create()} in {@code
 *     use(create())}. Such an identity only needs to be stable while visiting the same syntax tree.
 */
public final class TraceSymbol<S> {

    public enum State {
        /** The candidate belongs to a different target. */
        DIFFERENT,
        /** The adapter has no target identity, as can happen for an unassigned call. */
        NO_SYMBOL,
        /** The adapter supplied a target for dependent rules to match. */
        SYMBOL,
        /** The initial rule can match without checking an incoming target. */
        SYMBOL_IGNORED
    }

    private final S symbol;
    private final State state;

    private TraceSymbol(S symbol, State state) {
        this.symbol = symbol;
        this.state = state;
    }

    public S getSymbol() {
        return symbol;
    }

    @Nonnull
    public static <S> TraceSymbol<S> createFrom(@Nullable S symbol) {
        return new TraceSymbol<>(symbol, State.SYMBOL);
    }

    @Nonnull
    public static <S> TraceSymbol<S> createWithStateDifferent() {
        return new TraceSymbol<>(null, State.DIFFERENT);
    }

    @Nonnull
    public static <S> TraceSymbol<S> createWithStateNoSymbol() {
        return new TraceSymbol<>(null, State.NO_SYMBOL);
    }

    @Nonnull
    public static <S> TraceSymbol<S> createStart() {
        return new TraceSymbol<>(null, State.SYMBOL_IGNORED);
    }

    public boolean is(State state) {
        return this.state.equals(state);
    }

    public boolean isOneOf(State... states) {
        for (State s : states) {
            if (this.state.equals(s)) {
                return true;
            }
        }
        return false;
    }
}
