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
package com.ibm.engine.language.java;

import com.ibm.engine.detection.IBaseMethodVisitor;
import com.ibm.engine.detection.IDetectionEngine;
import com.ibm.engine.detection.TraceSymbol;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.*;

public class JavaBaseMethodVisitor extends BaseTreeVisitor implements IBaseMethodVisitor<Tree> {
    @Nonnull private final TraceSymbol<Symbol> traceSymbol;
    @Nonnull private final IDetectionEngine<Tree, Symbol> detectionEngine;

    public JavaBaseMethodVisitor(
            @Nonnull TraceSymbol<Symbol> traceSymbol,
            @Nonnull IDetectionEngine<Tree, Symbol> detectionEngine) {
        this.traceSymbol = traceSymbol;
        this.detectionEngine = detectionEngine;
    }

    @Override
    public void visitMethodDefinition(@Nonnull Tree method) {
        if (method instanceof MethodTree methodTree) {
            methodTree.accept(this);
        }
    }

    @Override
    public void visitReceiverCalls(@Nonnull Tree method, @Nonnull Tree receiver) {
        // Assigned receivers are matched against their variable by the detection engine.
        if (!traceSymbol.is(TraceSymbol.State.NO_SYMBOL)) {
            visitMethodDefinition(method);
            return;
        }

        // A lookup of the stored value starts another chain on the same object.
        visitCallChain(receiver);
        JavaMapReceiverTrace.visitLookups(receiver, this::visitCallChain);
    }

    private void visitCallChain(@Nonnull Tree receiver) {
        // Follow only receiver edges: in a().b(other()).c(), a() reaches b() and c(), but
        // other() reaches neither. The result of the last call may itself be assigned.
        MethodInvocationTree invocation = JavaTreeUtils.invocationOn(receiver);
        while (invocation != null) {
            detectionEngine.run(invocation);
            invocation = JavaTreeUtils.invocationOn(invocation);
        }
    }

    @Override
    public void visitMethodInvocation(@Nonnull MethodInvocationTree tree) {
        detectionEngine.run(traceSymbol, tree);
        super.visitMethodInvocation(tree);
    }

    @Override
    public void visitNewClass(@Nonnull NewClassTree tree) {
        detectionEngine.run(traceSymbol, tree);
        super.visitNewClass(tree);
    }

    @Override
    public void visitEnumConstant(@Nonnull EnumConstantTree tree) {
        detectionEngine.run(traceSymbol, tree);
        super.visitEnumConstant(tree);
    }
}
