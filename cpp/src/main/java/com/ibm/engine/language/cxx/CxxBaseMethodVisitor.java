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
package com.ibm.engine.language.cxx;

import com.ibm.engine.detection.IBaseMethodVisitor;
import com.ibm.engine.detection.IDetectionEngine;
import com.ibm.engine.detection.TraceSymbol;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.AstNodeType;
import javax.annotation.Nonnull;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.squidbridge.api.AstNodeTraversal;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.utils.CxxAstNodeHelper;

public class CxxBaseMethodVisitor implements IBaseMethodVisitor<AstNode> {
    private static final AstNodeType[] METHOD_INVOCATIONS = {CxxGrammarImpl.postfixExpression};

    @Nonnull private final TraceSymbol<Symbol> traceSymbol;
    @Nonnull private final IDetectionEngine<AstNode, Symbol> detectionEngine;

    public CxxBaseMethodVisitor(
            @Nonnull TraceSymbol<Symbol> traceSymbol,
            @Nonnull IDetectionEngine<AstNode, Symbol> detectionEngine) {
        this.traceSymbol = traceSymbol;
        this.detectionEngine = detectionEngine;
    }

    /**
     * Visits the calls of the method that may operate on the traced variable. A variable that holds
     * more than one object is not followed, since its calls cannot be told apart by the object they
     * are given, and neither is a value that is not stored or not a variable, since no later call
     * can be given it.
     */
    @Override
    public void visitMethodDefinition(@Nonnull AstNode method) {
        if (traceSymbol.is(TraceSymbol.State.NO_SYMBOL)
                || traceSymbol.is(TraceSymbol.State.DIFFERENT)
                || (traceSymbol.getSymbol() instanceof Symbol.VariableSymbol variable
                        && !CxxTreeUtils.holdsOneObject(variable))) {
            return;
        }
        if (method.is(CxxGrammarImpl.functionDefinition, CxxGrammarImpl.translationUnit)) {
            // sonar-cxx has no tree visitor to extend, so the method is traversed directly
            AstNodeTraversal.traverse(method, METHOD_INVOCATIONS, this::visitMethodInvocation);
        }
    }

    /**
     * A result that is not stored is a handle only to the call given it as its first argument, e.g.
     * {@code EVP_DigestInit_ex} in {@code EVP_DigestInit_ex(EVP_MD_CTX_new(), md, NULL)}, or as the
     * argument the rule declares, e.g. {@code EVP_EncryptInit_ex} in {@code EVP_EncryptInit_ex(ctx,
     * EVP_aes_256_gcm(), NULL, key, iv)}.
     */
    @Override
    public void visitReceiverCalls(@Nonnull AstNode method, @Nonnull AstNode receiver) {
        if (!traceSymbol.is(TraceSymbol.State.NO_SYMBOL)) {
            visitMethodDefinition(method);
            return;
        }
        final int position =
                detectionEngine instanceof CxxDetectionEngine cxx
                        ? cxx.followedObjectPosition()
                        : 0;
        CxxTreeUtils.getCallOnHandle(receiver, position).ifPresent(detectionEngine::run);
    }

    private void visitMethodInvocation(@Nonnull AstNode tree) {
        if (CxxAstNodeHelper.isFunctionCall(tree)) {
            detectionEngine.run(traceSymbol, tree);
        }
    }
}
