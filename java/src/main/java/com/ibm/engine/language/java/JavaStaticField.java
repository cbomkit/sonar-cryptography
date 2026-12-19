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
package com.ibm.engine.language.java;

import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.factory.IValueFactory;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.ExpressionTree;
import org.sonar.plugins.java.api.tree.IdentifierTree;
import org.sonar.plugins.java.api.tree.MemberSelectExpressionTree;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Passes a static final field's name to a value factory only when its declaring type is known. This
 * is for object constants, whose identity may be significant even when they have no compile-time
 * value. Qualified names and static imports have the same symbol.
 */
public record JavaStaticField(@Nonnull String owner, @Nonnull IValueFactory<Tree> factory)
        implements IValueFactory<Tree> {

    @Nonnull
    Optional<IdentifierTree> resolve(@Nonnull ExpressionTree argument) {
        var expression = JavaArgumentTrace.resolveLocal(argument).orElse(null);
        var field =
                expression instanceof MemberSelectExpressionTree select
                        ? select.identifier()
                        : expression;
        if (!(field instanceof IdentifierTree id)) {
            return Optional.empty();
        }
        var symbol = id.symbol();
        var declaringType = symbol.owner();
        if (symbol.isVariableSymbol()
                && symbol.isStatic()
                && symbol.isFinal()
                && declaringType != null
                && declaringType.type().is(owner)) {
            return Optional.of(id);
        }
        return Optional.empty();
    }

    @Override
    @Nonnull
    public Optional<IValue<Tree>> apply(@Nonnull ResolvedValue<Object, Tree> value) {
        return factory.apply(value);
    }
}
