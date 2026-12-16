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
package com.ibm.engine.language.csharp;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.factory.IValueFactory;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * Records one operation per bound argument, even when its value is unknown. Unlike a method action,
 * which is shared by all matching calls on a receiver, each value keeps its own call site.
 */
@FunctionalInterface
public interface CSharpBoundArgumentFactory extends IValueFactory<CSharpTree> {
    @Nonnull
    IValue<CSharpTree> create(@Nonnull CSharpTree call, @Nonnull CSharpTree argument);

    @Override
    default @Nonnull Optional<IValue<CSharpTree>> apply(
            @Nonnull ResolvedValue<Object, CSharpTree> value) {
        return value.value() instanceof CSharpTree argument
                ? Optional.of(create(value.tree(), argument))
                : Optional.empty();
    }
}
