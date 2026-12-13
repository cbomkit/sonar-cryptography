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

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Handler;
import com.ibm.engine.detection.IDetectionEngine;
import com.ibm.engine.detection.MethodDetection;
import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.detection.TraceSymbol;
import com.ibm.engine.detection.ValueDetection;
import com.ibm.engine.model.factory.IValueFactory;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.Parameter;
import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.GenericTokenType;
import com.sonar.cxx.sslr.api.Grammar;
import java.util.LinkedList;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.AstNodeSymbolExtension;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;
import org.sonar.cxx.utils.CxxAstNodeHelper;

/**
 * Applies a detection rule to C/C++ function calls.
 *
 * <p>Values are resolved within the file, see {@link CxxSemantic}. Values passed in by the callers
 * of a function are not followed yet, so no hooks are created and calls are not recorded for them.
 *
 * <p>A C API usually passes the object it operates on as an argument, {@code f(ctx, ...)}, rather
 * than calling a member function on it. Such a call is not an invocation on the variable, so a rule
 * followed from the call that created {@code ctx} reaches it only once the adapter can follow
 * handle arguments, which is not supported yet.
 */
public final class CxxDetectionEngine implements IDetectionEngine<AstNode, Symbol> {

    @Nonnull
    private final DetectionStore<
                    SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
            detectionStore;

    @Nonnull
    private final Handler<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
            handler;

    public CxxDetectionEngine(
            @Nonnull
                    DetectionStore<
                                    SquidCheck<Grammar>,
                                    AstNode,
                                    Symbol,
                                    SquidAstVisitorContext<Grammar>>
                            detectionStore,
            @Nonnull
                    Handler<SquidCheck<Grammar>, AstNode, Symbol, SquidAstVisitorContext<Grammar>>
                            handler) {
        this.detectionStore = detectionStore;
        this.handler = handler;
    }

    @Override
    public void run(@Nonnull AstNode tree) {
        run(TraceSymbol.createStart(), tree);
    }

    @Override
    public void run(@Nonnull TraceSymbol<Symbol> traceSymbol, @Nonnull AstNode tree) {
        if (CxxAstNodeHelper.isFunctionCall(tree)
                && detectionStore
                        .getDetectionRule()
                        .match(tree, handler.getLanguageSupport().translation())) {
            analyseExpression(traceSymbol, tree);
        }
    }

    @Nullable @Override
    public AstNode extractArgumentFromMethodCaller(
            @Nonnull AstNode methodDefinition,
            @Nonnull AstNode methodInvocation,
            @Nonnull AstNode methodParameterIdentifier) {
        return null;
    }

    @Nonnull
    @Override
    public <O> List<ResolvedValue<O, AstNode>> resolveValuesInInnerScope(
            @Nonnull Class<O> clazz,
            @Nonnull AstNode expression,
            @Nullable IValueFactory<AstNode> valueFactory) {
        return CxxSemantic.resolveValues(clazz, expression);
    }

    @Override
    public void resolveValuesInOuterScope(
            @Nonnull AstNode expression, @Nonnull Parameter<AstNode> parameter) {
        // values passed in by callers are not followed yet
    }

    @Override
    public <O> void resolveMethodReturnValues(
            @Nonnull Class<O> clazz,
            @Nonnull AstNode methodDefinition,
            @Nonnull Parameter<AstNode> parameter) {
        // only reached through hooks, which are not created yet
    }

    @Nullable @Override
    public <O> ResolvedValue<O, AstNode> resolveEnumValue(
            @Nonnull Class<O> clazz,
            @Nonnull AstNode enumClassDefinition,
            @Nonnull LinkedList<AstNode> selections) {
        // enum constants are resolved to their values with the other constants
        return null;
    }

    /**
     * The variable a call's result initializes or is assigned to: {@code x} of {@code T *x = f()}
     * and {@code x = f()}. A result stored elsewhere, such as {@code ctx->md = f()}, {@code a[i] =
     * f()} or {@code *p = f()}, or not stored, has no variable.
     */
    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getAssignedSymbol(@Nonnull AstNode expression) {
        final AstNode parent = expression.getParent();
        if (parent == null || parent.getLastChild() != expression) {
            return Optional.empty();
        }
        AstNode variable = null;
        if (parent.is(CxxGrammarImpl.initializer)
                && parent.getParent() != null
                && parent.getParent().is(CxxGrammarImpl.initDeclarator)) {
            final AstNode declaratorId = CxxAstNodeHelper.getDeclaratorId(parent.getParent());
            variable = declaratorId == null ? null : CxxSemantic.unwrap(declaratorId);
        } else if (parent.is(CxxGrammarImpl.assignmentExpression)) {
            // a pointer declaration read as an expression, T *x = f(), or an assignment x = f()
            variable = CxxAstNodeHelper.getPointerDeclarationIdentifierOf(parent);
            if (variable == null) {
                variable = CxxSemantic.unwrap(parent.getFirstChild());
            }
        }
        return Optional.ofNullable(variable == null ? null : variableOf(variable))
                .map(TraceSymbol::createFrom);
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getMethodInvocationParameterSymbol(
            @Nonnull AstNode methodInvocation, @Nonnull Parameter<AstNode> parameter) {
        if (!CxxAstNodeHelper.isFunctionCall(methodInvocation)) {
            return Optional.empty();
        }
        final List<AstNode> arguments = CxxAstNodeHelper.getFunctionCallArguments(methodInvocation);
        if (parameter.getIndex() >= arguments.size()) {
            return Optional.of(TraceSymbol.createWithStateDifferent());
        }
        final Symbol variable = variableOf(arguments.get(parameter.getIndex()));
        return Optional.of(
                variable == null
                        ? TraceSymbol.createWithStateNoSymbol()
                        : TraceSymbol.createFrom(variable));
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getNewClassParameterSymbol(
            @Nonnull AstNode newClass, @Nonnull Parameter<AstNode> parameter) {
        // constructor calls are not matched yet
        return Optional.empty();
    }

    @Override
    public boolean isInvocationOnVariable(
            AstNode methodInvocation, @Nonnull TraceSymbol<Symbol> variableSymbol) {
        return variableSymbol.is(TraceSymbol.State.SYMBOL)
                && CxxAstNodeHelper.isInvocationOnVariable(
                        methodInvocation, variableSymbol.getSymbol(), true);
    }

    @Override
    public boolean isInitForVariable(
            AstNode newClass, @Nonnull TraceSymbol<Symbol> variableSymbol) {
        return variableSymbol.is(TraceSymbol.State.SYMBOL)
                && getAssignedSymbol(newClass)
                        .map(TraceSymbol::getSymbol)
                        .filter(symbol -> symbol == variableSymbol.getSymbol())
                        .isPresent();
    }

    private void analyseExpression(
            @Nonnull TraceSymbol<Symbol> traceSymbol, @Nonnull AstNode call) {
        // A rule followed from another call applies only to the call the trace leads to.
        final boolean isInvocation =
                isInvocationOnVariable(call, traceSymbol) || isInitForVariable(call, traceSymbol);
        if (!isConnectedToTrace(isInvocation, traceSymbol, call)) {
            return;
        }

        if (detectionStore.getDetectionRule().is(MethodDetectionRule.class)) {
            detectionStore.onReceivingNewDetection(new MethodDetection<>(call, null));
            return;
        }

        final DetectionRule<AstNode> detectionRule =
                (DetectionRule<AstNode>) detectionStore.getDetectionRule();
        if (detectionRule.actionFactory() != null) {
            detectionStore.onReceivingNewDetection(new MethodDetection<>(call, null));
        }

        final List<AstNode> arguments = CxxAstNodeHelper.getFunctionCallArguments(call);
        for (Parameter<AstNode> parameter : detectionRule.parameters()) {
            final int index = parameter.getIndex();
            if (index >= arguments.size()) {
                continue;
            }
            final AstNode argument = arguments.get(index);

            if (parameter instanceof DetectableParameter<AstNode> detectableParameter) {
                final List<ResolvedValue<Object, AstNode>> resolvedValues =
                        resolveValuesInInnerScope(
                                Object.class, argument, detectableParameter.getiValueFactory());
                if (resolvedValues.isEmpty()) {
                    resolveValuesInOuterScope(argument, detectableParameter);
                }
                resolvedValues.stream()
                        .map(resolvedValue ->
                                new ValueDetection<>(
                                        resolvedValue, detectableParameter, call, call))
                        .forEach(detectionStore::onReceivingNewDetection);
            } else if (!parameter.getDetectionRules().isEmpty()) {
                // an argument that is a call is followed into that call only
                detectionStore.onDetectedDependingParameter(
                        parameter, argument, DetectionStore.Scope.EXPRESSION);
            }
        }
    }

    /**
     * Whether a call is one a rule followed from another call applies to. With no trace, every call
     * is. With a traced variable, a call made on it or initializing it is. When the variable is
     * unknown, a call whose result is not stored in a variable is. A call that cannot be the traced
     * one never is.
     */
    private boolean isConnectedToTrace(
            boolean isInvocation, @Nonnull TraceSymbol<Symbol> traceSymbol, @Nonnull AstNode call) {
        return !(traceSymbol.is(TraceSymbol.State.DIFFERENT)
                || (traceSymbol.is(TraceSymbol.State.SYMBOL) && !isInvocation)
                || (traceSymbol.is(TraceSymbol.State.NO_SYMBOL)
                        && getAssignedSymbol(call).isPresent()));
    }

    /** The variable an expression is, or null for any other expression. */
    @Nullable private static Symbol variableOf(@Nonnull AstNode expression) {
        final AstNode node = CxxSemantic.unwrap(expression);
        return node.is(GenericTokenType.IDENTIFIER)
                        && AstNodeSymbolExtension.getSymbol(node)
                                instanceof Symbol.VariableSymbol variable
                        && !variable.isUnknown()
                ? variable
                : null;
    }
}
