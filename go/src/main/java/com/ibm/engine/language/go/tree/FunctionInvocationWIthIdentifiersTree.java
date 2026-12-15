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
package com.ibm.engine.language.go.tree;

import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.go.impl.FunctionInvocationTreeImpl;
import org.sonar.plugins.go.api.BlockTree;
import org.sonar.plugins.go.api.FunctionInvocationTree;
import org.sonar.plugins.go.api.IdentifierTree;

public final class FunctionInvocationWIthIdentifiersTree extends FunctionInvocationTreeImpl
        implements FunctionInvocationTree, ITreeWithBlock {
    @Nonnull private final List<IdentifierTree> identifiers;
    @Nonnull private final BlockTree blockTree;
    @Nonnull private final FunctionInvocationTree invocation;
    @Nullable private final FunctionInvocationWIthIdentifiersTree nextCall;

    public FunctionInvocationWIthIdentifiersTree(
            @Nonnull FunctionInvocationTree functionInvocationTree,
            @Nullable List<IdentifierTree> identifiers,
            @Nonnull BlockTree blockTree) {
        this(functionInvocationTree, identifiers, blockTree, null);
    }

    public FunctionInvocationWIthIdentifiersTree(
            @Nonnull FunctionInvocationTree functionInvocationTree,
            @Nullable List<IdentifierTree> identifiers,
            @Nonnull BlockTree blockTree,
            @Nullable FunctionInvocationWIthIdentifiersTree nextCall) {
        super(
                functionInvocationTree.metaData(),
                functionInvocationTree.memberSelect(),
                functionInvocationTree.arguments(),
                functionInvocationTree.returnTypes());
        this.invocation = functionInvocationTree;
        this.identifiers = identifiers == null ? List.of() : identifiers;
        this.blockTree = blockTree;
        this.nextCall = nextCall;
    }

    @Nonnull
    public FunctionInvocationTree invocation() {
        return invocation;
    }

    /** The immediate call on this result, if any. Go trees have no parent pointer. */
    @Nullable public FunctionInvocationWIthIdentifiersTree nextCall() {
        return nextCall;
    }

    @Nonnull
    public List<IdentifierTree> identifiers() {
        return identifiers;
    }

    @Override
    public @Nonnull BlockTree blockTree() {
        return blockTree;
    }
}
