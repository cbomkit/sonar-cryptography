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

import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Token;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.TreeVisitor;

/**
 * Carries one use of a producer through argument and receiver traversal. The producer remains the
 * original syntax node for symbol identity, argument binding and source locations.
 */
record PythonArgumentTree(@Nonnull CallExpression producer, @Nonnull CallExpression useSite)
        implements Tree {
    @Nonnull
    static Tree unwrap(@Nonnull Tree tree) {
        return tree instanceof PythonArgumentTree argument ? argument.producer() : tree;
    }

    @Override
    public void accept(TreeVisitor visitor) {
        producer.accept(visitor);
    }

    @Override
    public boolean is(Kind... kinds) {
        return producer.is(kinds);
    }

    @Override
    public Token firstToken() {
        return producer.firstToken();
    }

    @Override
    public Token lastToken() {
        return producer.lastToken();
    }

    @Override
    @Nullable public Tree parent() {
        return producer.parent();
    }

    @Override
    public List<Tree> children() {
        return producer.children();
    }

    @Override
    public Kind getKind() {
        return producer.getKind();
    }
}
