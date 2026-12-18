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
import com.sonar.cxx.sslr.api.Grammar;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.cxx.parser.CxxGrammarImpl;
import org.sonar.cxx.squidbridge.SquidAstVisitorContext;
import org.sonar.cxx.squidbridge.api.Symbol;
import org.sonar.cxx.squidbridge.checks.SquidCheck;
import org.sonar.cxx.utils.CxxAstNodeHelper;
import org.sonar.cxx.utils.CxxConstantUtils;

/**
 * Applies a detection rule to C/C++ function calls.
 *
 * <p>Values are resolved within the file: literals and constant expressions, and local or global
 * variables through their initializer and plain assignments. Values passed in by callers and
 * returned by functions are not followed yet, so no hooks are created. sonar-cxx reads headers only
 * when the project configures them, so a macro defined in a header that is not read is a name
 * without a symbol and has no value.
 *
 * <p>A C API passes the object it operates on as an argument, {@code EVP_DigestUpdate(ctx, ...)},
 * rather than calling a member function on it. A call is an invocation on a variable when it is a
 * call of a member function on the variable, or when its first argument is the variable or its
 * address, {@code SHA256_Update(&c, ...)}: the EVP API and the legacy {@code Init} and {@code
 * Update} functions pass their object first. A rule whose function is given the object at another
 * position declares that parameter with {@code receivesFollowedObject()}, as for the context of
 * {@code SHA256_Final(md, &c)} or the cipher of {@code EVP_EncryptInit_ex(ctx, cipher, ...)}. Its
 * call is then an invocation on the variable only when the declared argument is the variable or its
 * address, not when the first one is or the variable is the receiver. Depending rules follow such a
 * handle from the variable a call's result is stored in, as {@code EVP_MD_CTX_new()} returns the
 * context, or from a parameter that declares them, as {@code EVP_DigestInit_ex(ctx, ...)} returns
 * only a status. A result that is not stored is the handle of the call it is the first argument of,
 * or the declared argument of.
 *
 * <p>Not followed: an object passed at a position other than the first, which the rule does not
 * declare, as in {@code RSA_sign(..., rsa)} without a declaration; a handle copied to another
 * variable, passed through a cast or stored through one; and a variable that holds more than one
 * object, such as a context that is freed and created again. The calls on a handle are not ordered,
 * so a context initialized twice has the calls that follow either initialization.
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
        if (CxxAstNodeHelper.isFunctionCall(tree)) {
            if (detectionStore
                    .getDetectionRule()
                    .match(tree, handler.getLanguageSupport().translation())) {
                this.analyseExpression(traceSymbol, tree);
            }
        }
    }

    @Nullable @Override
    public AstNode extractArgumentFromMethodCaller(
            @Nonnull AstNode methodDefinition,
            @Nonnull AstNode methodInvocation,
            @Nonnull AstNode methodParameterIdentifier) {
        // only used by hooks, which are not created yet
        return null;
    }

    @Nonnull
    @Override
    public <O> List<ResolvedValue<O, AstNode>> resolveValuesInInnerScope(
            @Nonnull Class<O> clazz,
            @Nonnull AstNode expression,
            @Nullable IValueFactory<AstNode> valueFactory) {
        return resolveValues(clazz, expression, new HashSet<>());
    }

    @Nonnull
    private <O> List<ResolvedValue<O, AstNode>> resolveValues(
            @Nonnull Class<O> clazz,
            @Nonnull AstNode tree,
            @Nonnull Set<Symbol> resolvingVariables) {
        final Optional<Symbol> symbol = CxxTreeUtils.extractIdentifierSymbol(tree);
        if (symbol.isPresent()) {
            if (symbol.get() instanceof Symbol.VariableSymbol variableSymbol) {
                // variable
                return resolveVariableValues(clazz, variableSymbol, resolvingVariables);
            }
            return Collections.emptyList();
        }
        // value
        final Optional<O> value = resolveConstant(clazz, tree);
        return value.map(t -> List.of(new ResolvedValue<>(t, tree)))
                .orElse(Collections.emptyList());
    }

    /**
     * Resolves the possible values of a variable by following the assignments to it and its
     * initializer. The assignment graph can contain cycles (e.g. {@code a = b;} together with
     * {@code b = a;}): a variable that is already being resolved further up the call chain is not
     * followed again, since it cannot contribute a new value and following it would recurse
     * forever.
     *
     * <p>A variable that may change other than by a plain assignment has no value: one that is
     * compound assigned ({@code x += 1}), incremented, or whose address is taken ({@code &x}), and
     * an array whose elements are not {@code const}. Neither has a parameter or a field.
     */
    @Nonnull
    private <O> List<ResolvedValue<O, AstNode>> resolveVariableValues(
            @Nonnull Class<O> clazz,
            @Nonnull Symbol.VariableSymbol variableSymbol,
            @Nonnull Set<Symbol> resolvingVariables) {
        if (variableSymbol.isParameter()
                || variableSymbol.isField()
                || CxxTreeUtils.isWritableArray(variableSymbol)) {
            return Collections.emptyList();
        }
        if (!resolvingVariables.add(variableSymbol)) {
            // cycle: this variable is already being resolved further up the call chain
            return Collections.emptyList();
        }
        try {
            final List<AstNode> assignedValues = new ArrayList<>();
            CxxTreeUtils.getInitializer(variableSymbol).ifPresent(assignedValues::add);

            // not only initialization, also other assignments
            for (Symbol.Usage usage : variableSymbol.usages()) {
                final AstNode usageNode = usage.node();
                if (usageNode == null) {
                    continue;
                }
                if (usage.kind() == Symbol.Usage.UsageKind.READ_WRITE
                        || CxxTreeUtils.isChangedIndirectly(usageNode)) {
                    return Collections.emptyList();
                }
                if (usage.kind() == Symbol.Usage.UsageKind.WRITE) {
                    final AstNode assignment =
                            usageNode.getFirstAncestor(CxxGrammarImpl.assignmentExpression);
                    if (assignment == null) {
                        return Collections.emptyList();
                    }
                    assignedValues.add(assignment.getLastChild());
                }
            }

            final Set<ResolvedValue<O, AstNode>> result = new LinkedHashSet<>();
            for (AstNode assignedValue : assignedValues) {
                result.addAll(resolveValues(clazz, assignedValue, resolvingVariables));
            }
            return new ArrayList<>(result);
        } finally {
            resolvingVariables.remove(variableSymbol);
        }
    }

    @Override
    public void resolveValuesInOuterScope(
            @Nonnull final AstNode expression, @Nonnull final Parameter<AstNode> parameter) {
        // values passed in by callers are not followed yet
    }

    @Override
    public <O> void resolveMethodReturnValues(
            @Nonnull final Class<O> clazz,
            @Nonnull final AstNode methodDefinition,
            @Nonnull final Parameter<AstNode> parameter) {
        // only used by hooks, which are not created yet
    }

    @Nullable @Override
    public <O> ResolvedValue<O, AstNode> resolveEnumValue(
            @Nonnull Class<O> clazz,
            @Nonnull AstNode enumClassDefinition,
            @Nonnull LinkedList<AstNode> selections) {
        // enum constants are resolved to their values with the other constants
        return null;
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getAssignedSymbol(@Nonnull AstNode expression) {
        // try to get the variable symbol
        return CxxTreeUtils.getAssignedSymbol(expression)
                .filter(Symbol.VariableSymbol.class::isInstance)
                .map(TraceSymbol::createFrom);
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getMethodInvocationParameterSymbol(
            @Nonnull AstNode methodInvocation, @Nonnull Parameter<AstNode> parameter) {
        if (CxxAstNodeHelper.isFunctionCall(methodInvocation)) {
            return getTraceSymbol(
                    parameter, CxxAstNodeHelper.getFunctionCallArguments(methodInvocation));
        }
        return Optional.empty();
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
        if (CxxAstNodeHelper.isFunctionCall(methodInvocation)) {
            if (!variableSymbol.is(TraceSymbol.State.SYMBOL)) {
                return false;
            }
            final Symbol variable = variableSymbol.getSymbol();
            if (variable == null) {
                return false;
            }
            final Optional<Integer> declared =
                    detectionStore.getDetectionRule().followedObjectIndex();
            if (declared.isPresent()) {
                return CxxTreeUtils.isCallOnHandle(methodInvocation, variable, declared.get());
            }
            return CxxAstNodeHelper.isInvocationOnVariable(methodInvocation, variable, true)
                    || CxxTreeUtils.isCallOnHandle(methodInvocation, variable, 0);
        }
        return false;
    }

    /**
     * The argument a call of this engine's rule is given the followed object as: the one the rule
     * declares, otherwise the first.
     */
    int followedObjectPosition() {
        return detectionStore.getDetectionRule().followedObjectIndex().orElse(0);
    }

    @Override
    public boolean isInitForVariable(
            AstNode newClass, @Nonnull TraceSymbol<Symbol> variableSymbol) {
        if (CxxAstNodeHelper.isFunctionCall(newClass)) {
            if (!variableSymbol.is(TraceSymbol.State.SYMBOL)) {
                return false;
            }

            final Symbol variable = variableSymbol.getSymbol();
            final Optional<Symbol> symbolOptional = CxxTreeUtils.getAssignedSymbol(newClass);
            if (symbolOptional.isEmpty()) {
                return false;
            }
            return symbolOptional.get() == variable;
        }
        return false;
    }

    @Nonnull
    private Optional<TraceSymbol<Symbol>> getTraceSymbol(
            @Nonnull Parameter<AstNode> parameter, @Nonnull List<AstNode> arguments) {
        if (parameter.getIndex() >= arguments.size()) {
            return Optional.of(TraceSymbol.createWithStateDifferent());
        }
        final AstNode arg = CxxTreeUtils.skipParentheses(arguments.get(parameter.getIndex()));
        final Optional<Symbol.VariableSymbol> variable = CxxTreeUtils.extractPassedVariable(arg);
        if (variable.isPresent()) {
            return Optional.of(TraceSymbol.createFrom(variable.get()));
        }
        if (CxxAstNodeHelper.isFunctionCall(arg)) {
            return Optional.of(TraceSymbol.createWithStateNoSymbol());
        }

        return Optional.of(TraceSymbol.createWithStateDifferent());
    }

    private void analyseExpression(
            @Nonnull TraceSymbol<Symbol> traceSymbol, @Nonnull AstNode expressionTree) {
        // check if it is an invocation
        final boolean isInvocation =
                isInvocationOnVariable(expressionTree, traceSymbol)
                        || isInitForVariable(expressionTree, traceSymbol);

        final Optional<Symbol> assignedSymbol = CxxTreeUtils.getAssignedSymbol(expressionTree);
        // Check if the variable symbols for the method (if applicable) are connected
        if (traceSymbol.is(TraceSymbol.State.DIFFERENT)
                ||
                // checks if a symbol is set and therefore expected, then check if the symbols
                // match.
                (traceSymbol.is(TraceSymbol.State.SYMBOL) && !isInvocation)
                ||
                // checks if no symbol is expected, but the matched method has one.
                (traceSymbol.is(TraceSymbol.State.NO_SYMBOL) && assignedSymbol.isPresent())) {
            return;
        }

        if (detectionStore.getDetectionRule().is(MethodDetectionRule.class)) {
            MethodDetection<AstNode> methodDetection = new MethodDetection<>(expressionTree, null);
            detectionStore.onReceivingNewDetection(methodDetection);
            return;
        }

        DetectionRule<AstNode> detectionRule =
                (DetectionRule<AstNode>) detectionStore.getDetectionRule();
        if (detectionRule.actionFactory() != null) {
            MethodDetection<AstNode> methodDetection = new MethodDetection<>(expressionTree, null);
            detectionStore.onReceivingNewDetection(methodDetection);
        }

        // Extracts the arguments for the provided expression
        final List<AstNode> arguments = CxxAstNodeHelper.getFunctionCallArguments(expressionTree);
        /*
         * Check if the matched method does have equal or less number of arguments compared to the index
         * of interested defined in the detection rule.
         * This will prevent an index out of bound
         */
        int index = 0;
        for (Parameter<AstNode> parameter : detectionRule.parameters()) {
            if (arguments.size() <= index) {
                index++;
                continue;
            }
            // the expression tree of the parameter
            final AstNode expression = arguments.get(index);

            if (parameter.is(DetectableParameter.class)) {
                DetectableParameter<AstNode> detectableParameter =
                        (DetectableParameter<AstNode>) parameter;
                // try to resolve value in inner scope
                List<ResolvedValue<Object, AstNode>> resolvedValues =
                        resolveValuesInInnerScope(
                                Object.class, expression, detectableParameter.getiValueFactory());
                if (resolvedValues.isEmpty()) {
                    // goto outer scope
                    resolveValuesInOuterScope(expression, detectableParameter);
                } else {
                    resolvedValues.stream()
                            .map(resolvedValue ->
                                    new ValueDetection<>(
                                            resolvedValue,
                                            detectableParameter,
                                            expressionTree,
                                            expressionTree))
                            .forEach(detectionStore::onReceivingNewDetection);
                }
            } else if (!parameter.getDetectionRules().isEmpty()) {
                final AstNode unwrapped = CxxTreeUtils.skipParentheses(expression);
                if (CxxAstNodeHelper.isFunctionCall(unwrapped)) {
                    // follow expression directly, do not find matching expression in the method
                    // scope
                    detectionStore.onDetectedDependingParameter(
                            parameter, unwrapped, DetectionStore.Scope.EXPRESSION);
                } else {
                    // handle next rules
                    detectionStore.onDetectedDependingParameter(
                            parameter, expressionTree, DetectionStore.Scope.ENCLOSED_METHOD);
                }
            }
            index++;
        }
    }

    /**
     * Returns the constant value of a given expression tree.
     *
     * @param clazz the class type to expect in the expression tree
     * @param tree the expression tree
     * @return an Optional with the constant value if found, otherwise empty.
     */
    @Nonnull
    private <T> Optional<T> resolveConstant(@Nonnull Class<T> clazz, @Nullable AstNode tree) {
        if (tree == null) {
            return Optional.empty();
        }

        final Object result = CxxConstantUtils.resolveAsConstant(tree);
        try {
            return Optional.ofNullable(clazz.cast(result));
        } catch (ClassCastException exc) {
            return Optional.empty();
        }
    }
}
