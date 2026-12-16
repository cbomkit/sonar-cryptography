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

import com.ibm.engine.model.IAction;
import java.util.Optional;
import java.util.function.Function;
import javax.annotation.Nonnull;

public interface IActionFactory<T> extends Function<T, Optional<IAction<T>>> {
    /** A dependent rule can observe the call consuming the result of the matched expression. */
    default Optional<IAction<T>> apply(@Nonnull T expression, @Nonnull T useSite) {
        return apply(expression);
    }
}
