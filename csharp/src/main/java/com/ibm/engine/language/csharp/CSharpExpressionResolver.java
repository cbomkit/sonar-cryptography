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

import com.ibm.engine.language.csharp.tree.CSharpIdentifierTree;
import com.ibm.engine.language.csharp.tree.CSharpMethodInvocationTree;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.engine.language.csharp.tree.CSharpVariable;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Follows the same unambiguous expression for argument binding and depending-rule detection. */
final class CSharpExpressionResolver {
    private CSharpExpressionResolver() {}

    @Nonnull
    static CSharpTree resolve(@Nonnull CSharpTree expression) {
        final Set<CSharpTree> resolving = Collections.newSetFromMap(new IdentityHashMap<>());
        while (resolving.add(expression)) {
            if (expression instanceof CSharpIdentifierTree identifier
                    && identifier.getScope() != null) {
                final CSharpTree initializer =
                        singleInitializer(identifier.getScope().lookup(identifier.getName()));
                if (initializer == null) {
                    break;
                }
                expression = initializer;
            } else if (expression instanceof CSharpMethodInvocationTree call
                    && call.getResolvedReturnValue() != null) {
                expression = call.getResolvedReturnValue();
            } else {
                break;
            }
        }
        return expression;
    }

    @Nullable static CSharpTree singleInitializer(@Nullable CSharpVariable variable) {
        if (variable == null) {
            return null;
        }
        // Parameters have an initializer only when every call site in the file agreed on one.
        if ((variable.kind() == CSharpVariable.Kind.LOCAL
                        || variable.kind() == CSharpVariable.Kind.FIELD)
                && variable.assignmentCount() != 1) {
            return null; // G4: no initializer, or conflicting reassignments
        }
        return variable.initializer();
    }
}
