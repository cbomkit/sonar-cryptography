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
 * Carries a call through matching and the call stack together with the facts of its file. The
 * engine only passes trees between language callbacks, so the facts travel with the call instead of
 * in a separate cache. Readers unwrap it with {@link #call(Tree)} and {@link #facts(Tree)}.
 *
 * <p>Two wrappers are equal when they wrap the same call, so the call stack still records each call
 * site once. Issue locations and translated values keep using the call itself.
 */
final class PythonCallTree implements Tree {
    @Nonnull private final CallExpression call;
    @Nonnull private final PythonFileFacts facts;

    PythonCallTree(@Nonnull CallExpression call, @Nonnull PythonFileFacts facts) {
        this.call = call;
        this.facts = facts;
    }

    @Nonnull
    CallExpression call() {
        return call;
    }

    @Nonnull
    PythonFileFacts facts() {
        return facts;
    }

    /** The call itself, whether or not the tree carries its file's facts. */
    @Nonnull
    static Tree call(@Nonnull Tree tree) {
        return tree instanceof PythonCallTree wrapper ? wrapper.call : tree;
    }

    /** The facts of the call's file, or none for a tree that was not wrapped. */
    @Nonnull
    static PythonFileFacts facts(@Nonnull Tree tree) {
        return tree instanceof PythonCallTree wrapper ? wrapper.facts : PythonFileFacts.UNKNOWN;
    }

    @Override
    public void accept(TreeVisitor visitor) {
        call.accept(visitor);
    }

    @Override
    public boolean is(Kind... kinds) {
        return call.is(kinds);
    }

    @Override
    public Token firstToken() {
        return call.firstToken();
    }

    @Override
    public Token lastToken() {
        return call.lastToken();
    }

    @Override
    @Nullable public Tree parent() {
        return call.parent();
    }

    @Override
    public List<Tree> children() {
        return call.children();
    }

    @Override
    public Kind getKind() {
        return call.getKind();
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof PythonCallTree wrapper && wrapper.call == call;
    }

    @Override
    public int hashCode() {
        return System.identityHashCode(call);
    }
}
