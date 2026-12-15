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
package com.ibm.engine.language.python;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.factory.IValueFactory;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/** Captures the call that produced an object and its constant settings at the argument's use. */
public final class PythonCallFactory implements IValueFactory<Tree> {
    private final Set<String> callees;
    final int index;
    final int size;

    public PythonCallFactory(@Nonnull String... callees) {
        this(Set.of(callees), -1, 0);
    }

    private PythonCallFactory(@Nonnull Set<String> callees, int index, int size) {
        this.callees = callees;
        this.index = index;
        this.size = size;
    }

    /** Read just the specified position in a fixed-length tuple or list. */
    @Nonnull
    public PythonCallFactory atIndex(int index, int size) {
        if (index < 0 || index >= size) {
            throw new IllegalArgumentException("Invalid sequence position");
        }
        return new PythonCallFactory(callees, index, size);
    }

    @Nonnull
    @Override
    public Optional<IValue<Tree>> apply(@Nonnull ResolvedValue<Object, Tree> value) {
        return value.value() instanceof Call call && callees.contains(call.callee())
                ? Optional.of(call)
                : Optional.empty();
    }

    /** The translator sees qualified names, never the expressions that supplied them. */
    public record Call(
            @Nonnull String callee,
            @Nonnull Map<String, String> arguments,
            @Nonnull Map<String, String> attributes,
            @Nonnull Tree location)
            implements IValue<Tree> {
        @Nonnull
        public Optional<String> argument(@Nonnull String name, int position) {
            return Optional.ofNullable(
                    arguments.getOrDefault(name, arguments.get(Integer.toString(position))));
        }

        @Nonnull
        @Override
        public Tree getLocation() {
            return location;
        }

        @Nonnull
        @Override
        public String asString() {
            return callee;
        }
    }
}
