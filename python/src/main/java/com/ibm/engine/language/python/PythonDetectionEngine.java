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
package com.ibm.engine.language.python;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.DetectionStoreWithHook;
import com.ibm.engine.detection.Handler;
import com.ibm.engine.detection.IDetectionEngine;
import com.ibm.engine.detection.IType;
import com.ibm.engine.detection.MatchContext;
import com.ibm.engine.detection.MethodDetection;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.detection.TraceSymbol;
import com.ibm.engine.detection.ValueDetection;
import com.ibm.engine.hooks.MethodInvocationHookWithParameterResolvement;
import com.ibm.engine.hooks.MethodInvocationHookWithReturnResolvement;
import com.ibm.engine.model.context.KeyDerivationFunctionContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.IValueFactory;
import com.ibm.engine.model.factory.KeySizeFactory;
import com.ibm.engine.model.factory.ParameterIdentifierFactory;
import com.ibm.engine.model.factory.ProtocolFactory;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.Parameter;
import java.util.Collections;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.AnnotatedAssignment;
import org.sonar.plugins.python.api.tree.Argument;
import org.sonar.plugins.python.api.tree.AssignmentStatement;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ExpressionList;
import org.sonar.plugins.python.api.tree.FunctionDef;
import org.sonar.plugins.python.api.tree.Name;
import org.sonar.plugins.python.api.tree.ParameterList;
import org.sonar.plugins.python.api.tree.QualifiedExpression;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;

public final class PythonDetectionEngine implements IDetectionEngine<Tree, Symbol> {

    @Nonnull
    private final DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore;

    @Nonnull private final Handler<PythonCheck, Tree, Symbol, PythonVisitorContext> handler;

    public PythonDetectionEngine(
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull Handler<PythonCheck, Tree, Symbol, PythonVisitorContext> handler) {
        this.detectionStore = detectionStore;
        this.handler = handler;
    }

    @Override
    public void run(@Nonnull Tree tree) {
        run(TraceSymbol.createStart(), tree);
    }

    @Override
    public void run(@Nonnull TraceSymbol<Symbol> traceSymbol, @Nonnull Tree tree) {
        if (!(PythonCallTree.call(PythonArgumentTree.unwrap(tree))
                instanceof CallExpression call)) {
            return;
        }

        // The call carries its file's facts into matching and the call stack, so the
        // receiver can be resolved through class attributes there.
        Tree site = withFacts(call);
        recordCall(site);

        // Both calls have the same tree kind in Python, so the rule determines the branch.
        IDetectionRule<Tree> rule = detectionStore.getDetectionRule();
        MethodMatcher<Tree> constructor = constructorMatcher(rule);
        if (constructor == null) {
            if (rule.match(site, handler.getLanguageSupport().translation())) {
                analyseExpression(traceSymbol, call, tree);
            }
        } else if (matchesConstructorTrace(call, traceSymbol)
                && matchesConstructor(call, rule, constructor)) {
            analyseExpression(traceSymbol, call, tree);
        }
    }

    /** The call with the facts of the file this store is analysing. */
    @Nonnull
    private Tree withFacts(@Nonnull CallExpression call) {
        return detectionStore.getScanContext() instanceof PythonScanContext context
                ? new PythonCallTree(call, context.facts())
                : call;
    }

    @Nullable private static MethodMatcher<Tree> constructorMatcher(@Nonnull IDetectionRule<Tree> rule) {
        MethodMatcher<Tree> matcher =
                switch (rule) {
                    case DetectionRule<Tree> detection -> detection.matchers();
                    case MethodDetectionRule<Tree> detection -> detection.matchers();
                    default -> null;
                };
        return matcher != null
                        && matcher.getMethodNamesSerializable()
                                .contains(PythonLanguageTranslation.CONSTRUCTOR_NAME)
                ? matcher
                : null;
    }

    private boolean matchesConstructor(
            @Nonnull CallExpression call,
            @Nonnull IDetectionRule<Tree> rule,
            @Nonnull MethodMatcher<Tree> matcher) {
        // Constructor rules match the full type name of the callee.
        Symbol callee = call.calleeSymbol();
        String qualifiedName = callee == null ? null : callee.fullyQualifiedName();
        if (qualifiedName == null) {
            return false;
        }

        // Use the ordinary Python argument type lookup for the constructor signature.
        MatchContext context = MatchContext.build(false, rule);
        List<IType> parameterTypes =
                handler.getLanguageSupport().translation().getMethodParameterTypes(context, call);
        return matcher.matchKeys(
                qualifiedName::equals, PythonLanguageTranslation.CONSTRUCTOR_NAME, parameterTypes);
    }

    private void recordCall(@Nonnull Tree invocation) {
        handler.addCallToCallStack(invocation, detectionStore.getScanContext(), null);
    }

    @Nullable @Override
    public Tree extractArgumentFromMethodCaller(
            @Nonnull Tree methodDefinition,
            @Nonnull Tree methodInvocation,
            @Nonnull Tree methodParameterIdentifier) {
        if (methodDefinition instanceof FunctionDef methodTree
                && PythonCallTree.call(methodInvocation)
                        instanceof CallExpression methodInvocationTree
                && methodParameterIdentifier instanceof Name identifierTree) {
            return PythonNamedArgumentBinder.extractArgumentFromMethodCaller(
                            methodTree, methodInvocationTree, identifierTree.name())
                    .orElse(null);
        }
        return null;
    }

    @Nonnull
    @Override
    public <O> List<ResolvedValue<O, Tree>> resolveValuesInInnerScope(
            @Nonnull Class<O> clazz,
            @Nonnull Tree expression,
            @Nullable IValueFactory<Tree> valueFactory) {
        if (expression instanceof Expression expressionTree) {
            return resolveValues(clazz, expressionTree, false);
        } else if (expression instanceof RegularArgument argument) {
            return resolveValues(clazz, argument.expression(), false);
        }
        return Collections.emptyList();
    }

    @Nonnull
    @Override
    public <O> List<ResolvedValue<O, Tree>> resolveValuesInInnerScope(
            @Nonnull Class<O> clazz,
            @Nonnull Tree methodDefinition,
            @Nonnull Tree methodInvocation,
            @Nonnull Tree expression,
            @Nullable IValueFactory<Tree> valueFactory) {
        if (!(methodDefinition instanceof FunctionDef methodTree)
                || !(PythonCallTree.call(methodInvocation)
                        instanceof CallExpression methodInvocationTree)
                || !(expression instanceof Expression expressionTree)) {
            return Collections.emptyList();
        }

        ParameterList parameterList = methodTree.parameters();
        if (parameterList == null
                || parameterList.nonTuple().size() != methodInvocationTree.arguments().size()) {
            return Collections.emptyList();
        }

        Map<org.sonar.plugins.python.api.tree.Parameter, Argument> argsMapping = new HashMap<>();
        for (org.sonar.plugins.python.api.tree.Parameter parameter : parameterList.nonTuple()) {
            Name parameterName = parameter.name();
            if (parameterName == null) {
                continue;
            }
            if (extractArgumentFromMethodCaller(methodDefinition, methodInvocation, parameterName)
                    instanceof Argument argument) {
                argsMapping.put(parameter, argument);
            }
        }

        LinkedList<Map<org.sonar.plugins.python.api.tree.Parameter, Argument>> argsMappingList =
                new LinkedList<>();
        argsMappingList.add(argsMapping);
        return PythonSemantic.resolveValues(
                clazz, expressionTree, argsMappingList, null, false, this);
    }

    @Nonnull
    private <O> List<ResolvedValue<O, Tree>> resolveValues(
            @Nonnull Class<O> clazz, @Nonnull Expression tree, boolean returnEnclosingParam) {
        return PythonSemantic.resolveValues(
                clazz, tree, new LinkedList<>(), null, returnEnclosingParam, this);
    }

    /** Exact rules accept only a single value at the traced argument's source. */
    @Nonnull
    private List<ResolvedValue<Object, Tree>> resolveVariableValues(
            @Nonnull DetectableParameter<Tree> parameter, @Nonnull Expression tree) {
        Optional<?> value;
        if (parameter.getParameterType().equals("int")) {
            boolean positive =
                    detectionStore.getDetectionValueContext()
                            instanceof KeyDerivationFunctionContext;
            value = PythonInteger.evaluate(tree).filter(n -> positive ? n > 0 : n >= 0);
        } else if (parameter.getiValueFactory() instanceof ParameterIdentifierFactory<?>
                || parameter.getiValueFactory() instanceof ProtocolFactory<?>) {
            // A string-only identifier must distinguish "256" from 256 and b"256". An untyped
            // identifier can also be an integer or a fully qualified imported constant.
            value =
                    parameter.getParameterType().equals("str")
                            ? PythonSemantic.resolveStringLiteral(tree)
                            : PythonArgumentTrace.constant(tree, parameter.getiValueFactory());
        } else if (parameter.getiValueFactory() instanceof AlgorithmFactory<?>) {
            // Preserve the full import path so the rule's factory can validate the package
            // before interpreting the module name as an algorithm.
            value = PythonExpressionResolver.getQualifiedName(tree);
        } else {
            List<ResolvedValue<Object, Tree>> resolvedValues =
                    resolveValuesInInnerScope(Object.class, tree, parameter.getiValueFactory());
            value =
                    resolvedValues.size() == 1
                            ? Optional.of(resolvedValues.get(0).value())
                            : Optional.empty();
        }
        return value.map(v -> List.of(new ResolvedValue<Object, Tree>(v, tree)))
                .orElse(Collections.emptyList());
    }

    @Override
    public void resolveValuesInOuterScope(
            @Nonnull final Tree expression, @Nonnull final Parameter<Tree> parameter) {
        Tree tree =
                expression instanceof RegularArgument argument ? argument.expression() : expression;
        if (tree instanceof Expression expressionTree) {
            Optional<Tree> optionalMethodTree =
                    handler.getLanguageSupport().getEnclosingMethod(expressionTree);
            if (optionalMethodTree.isEmpty()) {
                return;
            }
            Tree methodTree = optionalMethodTree.get();

            // Resolve the enclosing function parameter before registering its caller hook.
            List<ResolvedValue<Object, Tree>> resolvedValues =
                    resolveValues(Object.class, expressionTree, true);

            if (resolvedValues.size() != 1) {
                return;
            }
            final Tree resolvedParameter = resolvedValues.get(0).tree();

            createAMethodHook(methodTree, resolvedParameter, parameter, expressionTree);
        }
    }

    private void createAMethodHook(
            @Nonnull Tree methodTree,
            @Nullable Tree methodParameter,
            @Nonnull Parameter<Tree> parameter,
            @Nonnull Tree expressionToResolve) {
        final MatchContext matchContext =
                MatchContext.build(true, detectionStore.getDetectionRule());
        if (methodParameter == null) {
            MethodInvocationHookWithReturnResolvement<
                            PythonCheck, Tree, Symbol, PythonVisitorContext>
                    methodInvocationHookWithReturnResolvement =
                            new MethodInvocationHookWithReturnResolvement<>(
                                    methodTree, parameter, matchContext);
            if (this.detectionStore
                    instanceof
                    final DetectionStoreWithHook<PythonCheck, Tree, Symbol, PythonVisitorContext>
                            detectionStoreWithHook) {
                detectionStoreWithHook.onSuccessiveHook(methodInvocationHookWithReturnResolvement);
            } else {
                handler.addHookToHookRepository(methodInvocationHookWithReturnResolvement);
                detectionStore.onNewHookRegistration(methodInvocationHookWithReturnResolvement);
            }
            return;
        }

        MethodInvocationHookWithParameterResolvement<
                        PythonCheck, Tree, Symbol, PythonVisitorContext>
                methodInvocationHookWithParameterResolvement =
                        new MethodInvocationHookWithParameterResolvement<>(
                                methodTree,
                                methodParameter,
                                parameter,
                                matchContext,
                                expressionToResolve);
        if (this.detectionStore
                instanceof
                final DetectionStoreWithHook<PythonCheck, Tree, Symbol, PythonVisitorContext>
                        detectionStoreWithHook) {
            detectionStoreWithHook.onSuccessiveHook(methodInvocationHookWithParameterResolvement);
        } else {
            handler.addHookToHookRepository(methodInvocationHookWithParameterResolvement);
            detectionStore.onNewHookRegistration(methodInvocationHookWithParameterResolvement);
        }
    }

    @Override
    public <O> void resolveMethodReturnValues(
            @Nonnull final Class<O> clazz,
            @Nonnull final Tree methodDefinition,
            @Nonnull final Parameter<Tree> parameter) {
        // This method is not used in the Python implementation and does not need to be implemented
        throw new UnsupportedOperationException("Unimplemented method 'resolveMethodReturnValues'");
    }

    @Nullable @Override
    public <O> ResolvedValue<O, Tree> resolveEnumValue(
            @Nonnull Class<O> clazz,
            @Nonnull Tree enumClassDefinition,
            @Nonnull LinkedList<Tree> selections) {
        // TODO: Implement Python enum resolution.
        // https://docs.python.org/3/library/enum.html
        throw new UnsupportedOperationException("Unimplemented method 'resolveEnumValue'");
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getAssignedSymbol(@Nonnull Tree expression) {
        // Trace a call's result only when the assignment has a single target.
        expression = PythonArgumentTree.unwrap(expression);
        Tree parent =
                expression instanceof Expression value
                        ? PythonExpressionResolver.skipEnclosingParentheses(value).parent()
                        : expression.parent();
        if (parent instanceof AnnotatedAssignment annotated
                && annotated.variable() instanceof Name name) {
            return Optional.ofNullable(name.symbol()).map(TraceSymbol::createFrom);
        }
        if (parent == null || !parent.is(Tree.Kind.ASSIGNMENT_STMT)) {
            return Optional.empty();
        }

        AssignmentStatement assignmentStatement = (AssignmentStatement) parent;

        if (assignmentStatement.lhsExpressions().size() != 1) {
            return Optional.empty();
        }
        ExpressionList lhsExpressionList = assignmentStatement.lhsExpressions().get(0);

        List<Expression> lhsExpressions = lhsExpressionList.expressions();
        if (lhsExpressions.size() != 1) {
            return Optional.empty();
        }

        Expression lhsExpression = lhsExpressions.get(0);
        if (lhsExpression instanceof Name name) {
            return Optional.ofNullable(name.symbol()).map(TraceSymbol::createFrom);
        } else if (lhsExpression instanceof QualifiedExpression qualified) {
            return Optional.ofNullable(qualified.symbol()).map(TraceSymbol::createFrom);
        }

        // A subscript or destructuring assignment has no single traceable result.
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getMethodInvocationParameterSymbol(
            @Nonnull Tree methodInvocation, @Nonnull Parameter<Tree> parameter) {
        if (methodInvocation instanceof CallExpression methodInvocationTree) {
            return getTraceSymbol(parameter, methodInvocationTree.arguments());
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getNewClassParameterSymbol(
            @Nonnull Tree newClass, @Nonnull Parameter<Tree> parameter) {
        if (newClass instanceof CallExpression newClassTree) {
            return getTraceSymbol(parameter, newClassTree.arguments());
        }
        return Optional.empty();
    }

    @Override
    public boolean isInvocationOnVariable(
            @Nonnull Tree methodInvocation, @Nonnull TraceSymbol<Symbol> variableSymbol) {
        if (methodInvocation instanceof CallExpression methodInvocationTree) {
            if (!variableSymbol.is(TraceSymbol.State.SYMBOL)) {
                return false;
            }
            Symbol variable = variableSymbol.getSymbol();
            Expression methodSelect = methodInvocationTree.callee();
            if (variable == null || !methodSelect.is(Tree.Kind.QUALIFIED_EXPR)) {
                return false;
            }

            QualifiedExpression qualifiedExpression = (QualifiedExpression) methodSelect;
            if (qualifiedExpression.qualifier() instanceof Name name) {
                Optional<String> nameString = Optional.of(name).map(Name::symbol).map(Symbol::name);
                return nameString.isPresent() && nameString.get().equals(variable.name());
            }

            return false;
        }
        return false;
    }

    @Override
    public boolean isInitForVariable(
            @Nonnull Tree newClass, @Nonnull TraceSymbol<Symbol> variableSymbol) {
        if (!variableSymbol.is(TraceSymbol.State.SYMBOL)) {
            return false;
        }
        Symbol variable = variableSymbol.getSymbol();
        Optional<TraceSymbol<Symbol>> symbolOptional = getAssignedSymbol(newClass);
        if (symbolOptional.isEmpty()) {
            return false;
        }

        TraceSymbol<Symbol> traceSymbol = symbolOptional.get();
        Symbol symbol = traceSymbol.getSymbol();
        return variable != null && symbol.name().equals(variable.name());
    }

    @Nonnull
    private Optional<TraceSymbol<Symbol>> getTraceSymbol(
            @Nonnull Parameter<Tree> parameter, @Nonnull List<Argument> arguments) {
        if (detectionStore.getDetectionRule().shouldMatchExactTypes()) {
            // analyseExpression follows exact argument dependencies directly at their source.
            // DIFFERENT prevents a second search through the enclosing method for this parameter.
            // Receiver actions still use the constructor's assigned symbol via getAssignedSymbol.
            return Optional.of(TraceSymbol.createWithStateDifferent());
        }
        Optional<String> keywordName = parameter.getKeywordName();
        Argument argument;
        if (keywordName.isPresent()) {
            Optional<Argument> resolved =
                    PythonNamedArgumentBinder.findArgumentByKeyword(
                            keywordName.get(), parameter.getIndex(), arguments);
            if (resolved.isEmpty()) {
                return Optional.of(TraceSymbol.createWithStateDifferent());
            }
            argument = resolved.get();
        } else if (parameter.getIndex() >= arguments.size()) {
            return Optional.of(TraceSymbol.createWithStateDifferent());
        } else {
            argument = arguments.get(parameter.getIndex());
        }
        if (argument instanceof RegularArgument regular
                && regular.expression() instanceof Name name) {
            return Optional.of(TraceSymbol.createFrom(name.symbol()));
        }
        return Optional.of(TraceSymbol.createWithStateNoSymbol());
    }

    private boolean matchesConstructorTrace(
            @Nonnull CallExpression call, @Nonnull TraceSymbol<Symbol> traceSymbol) {
        // Inline constructor rules run directly on the argument expression.
        if (traceSymbol.is(TraceSymbol.State.SYMBOL_IGNORED)) {
            return true;
        }
        if (!traceSymbol.is(TraceSymbol.State.SYMBOL)) {
            return false;
        }

        // A constructor found in the enclosing function must initialize the traced variable.
        if (!(call.parent() instanceof AssignmentStatement assignment)
                || assignment.lhsExpressions().size() != 1) {
            return false;
        }
        List<Expression> targets = assignment.lhsExpressions().getFirst().expressions();
        return targets.size() == 1
                && targets.getFirst() instanceof Name name
                && name.symbol() != null
                && Objects.equals(name.symbol(), traceSymbol.getSymbol());
    }

    private void analyseExpression(
            @Nonnull TraceSymbol<Symbol> traceSymbol,
            @Nonnull CallExpression expressionTree,
            @Nonnull Tree receiver) {
        boolean exact = detectionStore.getDetectionRule().shouldMatchExactTypes();
        // Receiver calls and exact arguments have already been narrowed to one expression.
        if (exact && !traceSymbol.is(TraceSymbol.State.SYMBOL_IGNORED)) {
            return;
        }
        if (detectionStore.getDetectionRule().is(MethodDetectionRule.class)) {
            detectionStore.onReceivingNewDetection(new MethodDetection<>(receiver, expressionTree));
            return;
        }

        DetectionRule<Tree> detectionRule = (DetectionRule<Tree>) detectionStore.getDetectionRule();
        Optional<Map<Integer, Tree>> bindings =
                detectionRule.hasNamedMethodParameters()
                        ? detectionStore.bindNamedArguments(withFacts(expressionTree))
                        : Optional.empty();
        if (detectionRule.hasNamedMethodParameters() && bindings.isEmpty()) {
            return;
        }
        if (detectionRule.actionFactory() instanceof PythonConditionalAction action
                && !action.matches(detectionRule, expressionTree, bindings.orElse(Map.of()))) {
            return;
        }

        // A traced producer has one receiver, even when several of its arguments are captured.
        boolean tracedProducer = exact && receiver instanceof PythonArgumentTree;
        if (detectionRule.actionFactory() != null
                || (tracedProducer && !detectionRule.nextDetectionRules().isEmpty())) {
            detectionStore.onReceivingNewDetection(new MethodDetection<>(receiver, expressionTree));
        }

        // Python uses CallExpression for both method invocations and constructors.
        // Only argument dependencies still need a search by symbol.
        boolean isInvocation =
                isInvocationOnVariable(expressionTree, traceSymbol)
                        || isInitForVariable(expressionTree, traceSymbol);
        Optional<Symbol> assignedSymbol =
                getAssignedSymbol(expressionTree).map(TraceSymbol::getSymbol);
        if (traceSymbol.is(TraceSymbol.State.DIFFERENT)
                || (traceSymbol.is(TraceSymbol.State.SYMBOL) && !isInvocation)
                || (traceSymbol.is(TraceSymbol.State.NO_SYMBOL) && assignedSymbol.isPresent())) {
            return;
        }

        List<Argument> arguments = expressionTree.arguments();
        for (Parameter<Tree> parameter : detectionRule.parameters()) {
            boolean hasDependencies = !parameter.getDetectionRules().isEmpty();
            if (!(parameter instanceof DetectableParameter<Tree>) && !hasDependencies) {
                continue;
            }
            int index = parameter.getIndex();
            Tree expression;
            if (bindings.isPresent()) {
                expression = bindings.get().get(index);
                if (expression == null) {
                    continue;
                }
            } else {
                if (arguments.size() <= index) {
                    continue;
                }
                expression = arguments.get(index);
                if (expression instanceof RegularArgument regularArgument) {
                    expression = regularArgument.expression();
                }
            }
            if (!exact) {
                processParameterExpression(parameter, expression, expressionTree);
            } else if (expression instanceof Expression argument) {
                processExactParameterExpression(
                        parameter, argument, expressionTree, tracedProducer);
            }
        }
    }

    private void processExactParameterExpression(
            @Nonnull Parameter<Tree> parameter,
            @Nonnull Expression argument,
            @Nonnull CallExpression call,
            boolean tracedProducer) {
        // Only the call producing this argument can supply its dependencies.
        if (!(parameter.selectArgument(argument).orElse(null) instanceof Expression selected)) {
            return;
        }
        Expression source = PythonExpressionResolver.traceVariable(selected).orElse(null);
        if (source == null) {
            return;
        }
        if (!parameter.getDetectionRules().isEmpty() && source instanceof CallExpression producer) {
            detectionStore.onDetectedDependingParameter(
                    parameter,
                    new PythonArgumentTree(producer, call),
                    DetectionStore.Scope.EXPRESSION);
        } else if (parameter instanceof DetectableParameter<Tree> detectableParameter) {
            for (var value : resolveVariableValues(detectableParameter, source)) {
                var detection = new ValueDetection<>(value, detectableParameter, call, call);
                if (tracedProducer) {
                    detectionStore.captureValue(detection);
                } else {
                    detectionStore.onReceivingNewDetection(detection);
                }
            }
        }
    }

    /** An attribute rule observes one resolved write rather than visiting method calls. */
    boolean detectAttribute(@Nonnull PythonArgumentTree argument) {
        DetectableParameter<Tree> attribute =
                PythonArgumentTrace.attributeParameter(detectionStore.getDetectionRule())
                        .orElse(null);
        if (attribute == null) {
            return false;
        }
        Tree use = argument.useSite();
        PythonArgumentTrace.resolveAttribute(argument.producer(), use, attribute)
                .ifPresent(value ->
                        detectionStore.captureValue(
                                new ValueDetection<>(
                                        new ResolvedValue<>(value, use),
                                        attribute,
                                        argument.producer(),
                                        use)));
        return true;
    }

    private void processParameterExpression(
            @Nonnull Parameter<Tree> parameter,
            @Nonnull Tree expression,
            @Nonnull CallExpression expressionTree) {
        if (parameter instanceof DetectableParameter<Tree> detectableParameter) {
            // A bytes-typed KeySizeFactory measures a literal in the current scope.
            boolean measuresBytes =
                    detectableParameter.getiValueFactory() instanceof KeySizeFactory<?>
                            && "bytes".equals(detectableParameter.getParameterType());
            List<ResolvedValue<Object, Tree>> resolvedValues =
                    resolveValuesInInnerScope(
                            Object.class, expression, detectableParameter.getiValueFactory());
            if (measuresBytes) {
                resolvedValues =
                        PythonSemantic.resolveByteLength(expression, resolvedValues)
                                .map(length -> new ResolvedValue<Object, Tree>(length, expression))
                                .stream()
                                .toList();
            }

            // Capture local values and use outer scope resolution for other parameter types.
            if (resolvedValues.isEmpty()) {
                if (!measuresBytes) {
                    resolveValuesInOuterScope(expression, detectableParameter);
                }
            } else {
                final DetectableParameter<Tree> capturedParameter =
                        followConstructorDependencies(detectableParameter, expression);
                resolvedValues.stream()
                        .map(resolvedValue ->
                                new ValueDetection<>(
                                        resolvedValue,
                                        capturedParameter,
                                        expressionTree,
                                        expressionTree))
                        .forEach(detectionStore::onReceivingNewDetection);
            }
        } else if (!parameter.getDetectionRules().isEmpty()) {
            /*
             * This case is reached when the parameter is not a DetectableParameter (the rule does not contains `.shouldBeDetectedAs`),
             * but has depending detection rules (the rule contain `.addDependingDetectionRules`).
             * This happens usually for parameters that are intermediary function, that we have to resolve but we don't want to capture their value.
             * In this case, we resolve the parameter with the depending detection rule with an EXPRESSION scope,
             * this way we ensure to only resolve the right parameter content and not similar calls in the same function scope.
             */
            detectionStore.onDetectedDependingParameter(
                    parameter, expression, DetectionStore.Scope.EXPRESSION);
        }
    }

    @Nonnull
    private DetectableParameter<Tree> followConstructorDependencies(
            @Nonnull DetectableParameter<Tree> parameter, @Nonnull Tree argument) {
        // Keep the TraceSymbol path when exactly one binding can supply the argument.
        if (parameter.getDetectionRules().isEmpty()
                || (argument instanceof Name name
                        && PythonSemantic.singleBinding(name).isPresent())) {
            return parameter;
        }

        // An inline argument has no variable symbol. Run constructor rules on the exact call.
        List<IDetectionRule<Tree>> constructors = new LinkedList<>();
        List<IDetectionRule<Tree>> otherRules = new LinkedList<>();
        for (IDetectionRule<Tree> rule : parameter.getDetectionRules()) {
            if (constructorMatcher(rule) != null) {
                constructors.add(rule);
            } else {
                otherRules.add(rule);
            }
        }
        if (constructors.isEmpty()) {
            return parameter;
        }
        if (argument instanceof CallExpression call) {
            Parameter<Tree> constructorParameter =
                    new Parameter<>(
                            parameter.getParameterType(),
                            parameter.getIndex(),
                            parameter.shouldMatchExactTypes(),
                            constructors);
            detectionStore.onDetectedDependingParameter(
                    constructorParameter, call, DetectionStore.Scope.EXPRESSION);
        }

        // Keep the value capture and the remaining dependent rules on the normal path.
        return new DetectableParameter<>(
                parameter.getParameterType(),
                parameter.getIndex(),
                parameter.shouldMatchExactTypes(),
                parameter.getiValueFactory(),
                otherRules,
                parameter.getShouldBeMovedUnder().orElse(null),
                parameter.getKeywordName().orElse(null),
                parameter.isKeywordOptional());
    }
}
