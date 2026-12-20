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
package com.ibm.engine.language.go;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.detection.Handler;
import com.ibm.engine.detection.IDetectionEngine;
import com.ibm.engine.detection.MethodDetection;
import com.ibm.engine.detection.ResolvedValue;
import com.ibm.engine.detection.TraceSymbol;
import com.ibm.engine.detection.ValueDetection;
import com.ibm.engine.language.go.tree.CompositeLiteralWithBlockTree;
import com.ibm.engine.language.go.tree.FunctionInvocationWIthIdentifiersTree;
import com.ibm.engine.language.go.tree.IdentifierWithBlockTree;
import com.ibm.engine.model.factory.IValueFactory;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.Parameter;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.go.symbols.Symbol;
import org.sonar.go.symbols.Usage;
import org.sonar.go.symbols.Usage.UsageType;
import org.sonar.go.utils.ExpressionUtils;
import org.sonar.plugins.go.api.BlockTree;
import org.sonar.plugins.go.api.CompositeLiteralTree;
import org.sonar.plugins.go.api.FunctionDeclarationTree;
import org.sonar.plugins.go.api.FunctionInvocationTree;
import org.sonar.plugins.go.api.HasSymbol;
import org.sonar.plugins.go.api.IdentifierTree;
import org.sonar.plugins.go.api.LiteralTree;
import org.sonar.plugins.go.api.MemberSelectTree;
import org.sonar.plugins.go.api.ParameterTree;
import org.sonar.plugins.go.api.Tree;
import org.sonar.plugins.go.api.UnaryExpressionTree;
import org.sonar.plugins.go.api.checks.GoCheck;

/**
 * Detection engine implementation for Go. Handles detection of cryptographic patterns in Go AST.
 */
@SuppressWarnings("java:S3776")
public final class GoDetectionEngine implements IDetectionEngine<Tree, Symbol> {

    @Nonnull private final DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore;

    @Nonnull private final Handler<GoCheck, Tree, Symbol, GoScanContext> handler;

    public GoDetectionEngine(
            @Nonnull DetectionStore<GoCheck, Tree, Symbol, GoScanContext> detectionStore,
            @Nonnull Handler<GoCheck, Tree, Symbol, GoScanContext> handler) {
        this.detectionStore = detectionStore;
        this.handler = handler;
    }

    @Override
    public void run(@Nonnull Tree tree) {
        run(TraceSymbol.createStart(), tree);
    }

    @Override
    public void run(@Nonnull TraceSymbol<Symbol> traceSymbol, @Nonnull Tree tree) {
        var rule = detectionStore.getDetectionRule();
        if (tree instanceof IdentifierWithBlockTree argument) {
            GoArgumentTrace.resolve(argument, traceSymbol.getSymbol(), rule).ifPresent(this::run);
        } else if (tree instanceof BlockTree blockTree) {
            GoBaseMethodVisitor.visitBlock(blockTree, candidate -> run(traceSymbol, candidate));
        } else if (!traceSymbol.is(TraceSymbol.State.SYMBOL_IGNORED)
                && !isInitForVariable(tree, traceSymbol)) {
            return;
        } else if (tree instanceof MemberSelectTree reference) {
            // A function passed as an argument, e.g. sha256.New in hmac.New.
            handler.addCallToCallStack(reference, detectionStore.getScanContext(), null);
            if (rule.match(reference, handler.getLanguageSupport().translation())) {
                this.analyseExpressionForFunctionReference(reference);
            }
        } else if (tree instanceof FunctionInvocationWIthIdentifiersTree call) {
            handler.addCallToCallStack(call, detectionStore.getScanContext(), null);
            if (rule.match(call, handler.getLanguageSupport().translation())) {
                this.analyseExpression(call);
            }
        } else if (tree instanceof CompositeLiteralWithBlockTree literal) {
            if (rule.match(literal, handler.getLanguageSupport().translation())) {
                this.analyseCompositeLiteral(literal);
            }
        }
    }

    /**
     * A constructor can be both a root rule and a dependency of a call. Share this listener across
     * the scope so only calls that emitted a finding take precedence over the standalone literal.
     */
    @Nonnull
    public static Consumer<Finding<GoCheck, Tree, Symbol, GoScanContext>> distinctFindings(
            @Nonnull List<IDetectionRule<Tree>> roots,
            @Nonnull Consumer<Finding<GoCheck, Tree, Symbol, GoScanContext>> report) {
        record Site(CompositeLiteralTree literal, IDetectionRule<Tree> rule) {}
        Map<Site, Set<List<Tree>>> uses = new HashMap<>();
        return finding -> {
            var rule = finding.detectionStore().getDetectionRule();
            if (finding.getMarkerTree() instanceof CompositeLiteralWithBlockTree literal
                    && roots.contains(rule)) {
                var site = new Site(literal.compositeLiteralTree(), rule);
                if (finding.level() == 0 && uses.containsKey(site)) {
                    return;
                }
                if (finding.level() > 0
                        && !uses.computeIfAbsent(site, ignored -> new HashSet<>())
                                .add(fieldValues(literal, rule))) {
                    return;
                }
            }
            report.accept(finding);
        };
    }

    /** A repeated use adds evidence only when a field the rule reads has changed. */
    private static List<Tree> fieldValues(
            CompositeLiteralWithBlockTree literal, IDetectionRule<Tree> rule) {
        if (!(rule instanceof DetectionRule<Tree> detection)) {
            return List.of();
        }
        return detection.parameters().stream()
                .map(parameter -> literal.fields().get(parameter.getParameterType()))
                .toList();
    }

    @Nullable @Override
    public Tree extractArgumentFromMethodCaller(
            @Nonnull Tree methodDefinition,
            @Nonnull Tree methodInvocation,
            @Nonnull Tree methodParameterIdentifier) {
        if (methodDefinition instanceof FunctionDeclarationTree functionDecl
                && methodInvocation
                        instanceof FunctionInvocationWIthIdentifiersTree functionInvocation
                && methodParameterIdentifier instanceof IdentifierTree paramIdentifier) {

            List<Tree> formalParameters = functionDecl.formalParameters();
            List<Tree> arguments = functionInvocation.arguments();

            if (formalParameters == null || arguments == null) {
                return null;
            }

            // Check parameter counts match
            if (formalParameters.size() != arguments.size()) {
                return null;
            }

            // Get the target parameter name
            String targetParamName = paramIdentifier.name();

            // Find the index of the parameter in the formal parameters
            for (int i = 0; i < formalParameters.size(); i++) {
                Tree param = formalParameters.get(i);
                String paramName = null;

                // Handle ParameterTree (formal parameter)
                if (param instanceof ParameterTree parameterTree) {
                    IdentifierTree identifier = parameterTree.identifier();
                    if (identifier != null) {
                        paramName = identifier.name();
                    }
                } else if (param instanceof IdentifierTree identifier) {
                    paramName = identifier.name();
                }

                if (paramName != null && paramName.equals(targetParamName)) {
                    return arguments.get(i);
                }
            }
        }
        return null;
    }

    @Nonnull
    @Override
    public <O> List<ResolvedValue<O, Tree>> resolveValuesInInnerScope(
            @Nonnull Class<O> clazz,
            @Nonnull Tree expression,
            @Nullable IValueFactory<Tree> valueFactory) {
        return resolveValues(clazz, expression, valueFactory, new LinkedList<>());
    }

    /**
     * Resolves values from a Go AST tree, following variable references and function calls.
     *
     * <p>Similar to the Java implementation, this method recursively traverses the AST to resolve
     * values. Go's AST API has more limited symbol resolution compared to Java, so some advanced
     * resolution (like following variable assignments across scopes) may not be fully supported.
     *
     * @param clazz the class type to expect in the expression tree
     * @param tree the tree to resolve
     * @param valueFactory optional value factory for custom value creation
     * @param selections accumulated member selections for tracking traversal
     * @return list of resolved values
     */
    @Nonnull
    @SuppressWarnings("java:S6541")
    private <O> List<ResolvedValue<O, Tree>> resolveValues(
            @Nonnull Class<O> clazz,
            @Nonnull Tree tree,
            @Nullable IValueFactory<Tree> valueFactory,
            @Nonnull LinkedList<Tree> selections) {
        // Prevent infinite recursion
        if (selections.size() > 15) {
            return Collections.emptyList();
        }

        // Handle IdentifierTree - variable references
        if (tree instanceof IdentifierTree identifierTree) {
            Symbol symbol = identifierTree.symbol();
            if (symbol != null) {
                List<Usage> usages = symbol.getUsages();
                if (usages != null && !usages.isEmpty()) {
                    LinkedList<ResolvedValue<O, Tree>> result = new LinkedList<>();

                    for (Usage usage : usages) {
                        // Skip the current identifier to avoid self-reference
                        if (usage.identifier() == identifierTree) {
                            continue;
                        }

                        UsageType usageType = usage.type();
                        Tree valueTree = usage.value();

                        if (usageType == UsageType.DECLARATION) {
                            // Variable declaration with initializer
                            if (valueTree != null) {
                                Optional<O> constValue = resolveConstant(clazz, valueTree);
                                if (constValue.isPresent()) {
                                    result.addFirst(
                                            new ResolvedValue<>(constValue.get(), valueTree));
                                } else {
                                    // Recursively resolve the initializer
                                    result.addAll(
                                            resolveValues(
                                                    clazz, valueTree, valueFactory, selections));
                                }
                            }
                        } else if (usageType == UsageType.ASSIGNMENT) {
                            // Variable assignment - resolve the assigned expression
                            if (valueTree != null) {
                                result.addAll(
                                        resolveValues(clazz, valueTree, valueFactory, selections));
                            }
                        }
                        // REFERENCE and PARAMETER are resolved outside
                    }

                    if (!result.isEmpty()) {
                        return result;
                    }
                }
            }
        }

        // Handle MemberSelectTree - pkg.member or receiver.method patterns
        if (tree instanceof MemberSelectTree memberSelectTree) {
            selections.addFirst(memberSelectTree);
            // Try to resolve the identifier part first (the selected member name)
            IdentifierTree identifier = memberSelectTree.identifier();
            if (identifier != null) {
                String name = identifier.name();
                Optional<O> value = resolveConstant(clazz, name);
                if (value.isPresent()) {
                    return List.of(new ResolvedValue<>(value.get(), tree));
                }
            }
            // Fall through to resolving the expression (receiver/package)
            Tree expression = memberSelectTree.expression();
            if (expression != null) {
                return resolveValues(clazz, expression, valueFactory, selections);
            }
            return Collections.emptyList();
        }

        // Handle FunctionInvocationTree - function calls
        if (tree instanceof FunctionInvocationTree functionInvocation) {
            selections.addFirst(functionInvocation);
            // Special handling for make([]byte, n) - extract size from second argument
            Tree memberSelect = functionInvocation.memberSelect();

            if (memberSelect instanceof IdentifierTree makeIdentifier
                    && "make".equals(makeIdentifier.name())) {
                final List<Tree> makeArgs = functionInvocation.arguments();
                if (makeArgs != null && makeArgs.size() >= 2) {
                    // Second argument is the size
                    final Tree sizeArg = makeArgs.get(1);
                    List<ResolvedValue<O, Tree>> result =
                            resolveValues(clazz, sizeArg, valueFactory, selections);
                    if (!result.isEmpty()) {
                        return result;
                    }
                }
            }

            // Try to resolve via member select (the function being called)
            if (memberSelect != null) {
                List<ResolvedValue<O, Tree>> result =
                        resolveValues(clazz, memberSelect, valueFactory, selections);
                if (!result.isEmpty()) {
                    return result;
                }
            }
            // For some cases, resolve arguments (e.g., when the function wraps a value)
            List<Tree> arguments = functionInvocation.arguments();
            if (arguments != null && arguments.size() == 1) {
                // Single argument functions might be wrappers
                return resolveValues(clazz, arguments.get(0), valueFactory, selections);
            }
            return Collections.emptyList();
        }

        if (tree instanceof UnaryExpressionTree unaryExpressionTree) {
            return resolveValues(clazz, unaryExpressionTree.operand(), valueFactory, selections);
        }

        if (tree instanceof CompositeLiteralTree compositeLiteralTree) {
            LinkedList<ResolvedValue<O, Tree>> result = new LinkedList<>();
            for (Tree element : compositeLiteralTree.elements()) {
                result.addAll(resolveValues(clazz, element, valueFactory, selections));
            }

            if (!result.isEmpty()) {
                return result;
            }
        }

        // Handle LiteralTree - direct values
        if (tree instanceof LiteralTree literalTree) {
            String literalValue = literalTree.value();
            Optional<O> value = resolveConstant(clazz, literalValue);
            return value.map(v -> List.of(new ResolvedValue<>(v, tree)))
                    .orElse(Collections.emptyList());
        }

        return Collections.emptyList();
    }

    /**
     * Resolves a constant value from a Tree (typically a LiteralTree).
     *
     * @param clazz the class type to expect
     * @param tree the tree to extract the constant value from
     * @return an Optional with the constant value if found, otherwise empty
     */
    @Nonnull
    private <O> Optional<O> resolveConstant(@Nonnull Class<O> clazz, @Nonnull Tree tree) {
        if (tree instanceof LiteralTree literalTree) {
            return resolveConstant(clazz, literalTree.value());
        }
        return Optional.empty();
    }

    /**
     * Resolves a constant value from a string representation.
     *
     * @param clazz the class type to expect
     * @param value the string value to resolve
     * @return an Optional with the constant value if it can be cast to the requested type
     */
    @Nonnull
    @SuppressWarnings("unchecked")
    private <O> Optional<O> resolveConstant(@Nonnull Class<O> clazz, @Nullable String value) {
        if (value == null) {
            return Optional.empty();
        }

        try {
            // Try to cast directly if the expected class is String
            if (clazz == String.class) {
                return Optional.of(clazz.cast(value));
            }
            // Try to parse as Integer
            if (clazz == Integer.class || clazz == Object.class) {
                try {
                    Integer intValue = Integer.parseInt(value);
                    if (clazz == Integer.class) {
                        return Optional.of(clazz.cast(intValue));
                    }
                    // For Object.class, return as Object
                    return Optional.of((O) intValue);
                } catch (NumberFormatException e) {
                    // Not an integer, continue
                }
            }
            // For Object.class, return the string value
            if (clazz == Object.class) {
                return Optional.of((O) value);
            }
            return Optional.empty();
        } catch (ClassCastException e) {
            return Optional.empty();
        }
    }

    @Override
    public void resolveValuesInOuterScope(
            @Nonnull Tree expression, @Nonnull Parameter<Tree> parameter) {
        // Go scope resolution is limited in the current API
        // Cross-function value resolution is not fully supported
    }

    @Override
    public <O> void resolveMethodReturnValues(
            @Nonnull Class<O> clazz,
            @Nonnull Tree methodDefinition,
            @Nonnull Parameter<Tree> parameter) {
        // Go return value resolution is not currently supported
    }

    @Nullable @Override
    public <O> ResolvedValue<O, Tree> resolveEnumValue(
            @Nonnull Class<O> clazz,
            @Nonnull Tree enumClassDefinition,
            @Nonnull LinkedList<Tree> selections) {
        // Go uses const blocks instead of enums, not currently supported
        return null;
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getAssignedSymbol(@Nonnull Tree expression) {
        // Try to get symbol from expression if it implements HasSymbol
        if (expression instanceof HasSymbol hasSymbol) {
            Symbol symbol = hasSymbol.symbol();
            if (symbol != null) {
                return Optional.of(TraceSymbol.createFrom(symbol));
            }
        } else if (expression
                instanceof
                FunctionInvocationWIthIdentifiersTree functionInvocationWIthIdentifiersTree) {
            for (IdentifierTree identifierTree :
                    functionInvocationWIthIdentifiersTree.identifiers()) {
                if ("error".equals(identifierTree.type()) || "_".equals(identifierTree.name())) {
                    continue;
                }
                return Optional.ofNullable(identifierTree.symbol()).map(TraceSymbol::createFrom);
            }
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getMethodInvocationParameterSymbol(
            @Nonnull Tree methodInvocation, @Nonnull Parameter<Tree> parameter) {
        if (methodInvocation instanceof IdentifierWithBlockTree argument) {
            return Optional.ofNullable(argument.identifierTree().symbol())
                    .map(TraceSymbol::createFrom);
        }
        if (methodInvocation instanceof FunctionInvocationTree functionInvocation) {
            List<Tree> arguments = functionInvocation.arguments();
            if (arguments != null
                    && parameter.getIndex() >= 0
                    && parameter.getIndex() < arguments.size()) {
                Tree arg = arguments.get(parameter.getIndex());
                if (arg instanceof HasSymbol hasSymbol) {
                    Symbol symbol = hasSymbol.symbol();
                    if (symbol != null) {
                        return Optional.of(TraceSymbol.createFrom(symbol));
                    }
                }
                return Optional.of(TraceSymbol.createWithStateNoSymbol());
            }
            return Optional.of(TraceSymbol.createWithStateDifferent());
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    public Optional<TraceSymbol<Symbol>> getNewClassParameterSymbol(
            @Nonnull Tree newClass, @Nonnull Parameter<Tree> parameter) {
        // Go doesn't have new class syntax - function calls are used instead
        // This is effectively the same as getMethodInvocationParameterSymbol
        return getMethodInvocationParameterSymbol(newClass, parameter);
    }

    @Override
    public boolean isInvocationOnVariable(
            Tree methodInvocation, @Nonnull TraceSymbol<Symbol> variableSymbol) {
        Symbol variable = variableSymbol.getSymbol();
        if (variable == null
                || !(methodInvocation instanceof FunctionInvocationTree call)
                || !(call.memberSelect() instanceof MemberSelectTree member)
                || !(ExpressionUtils.skipParentheses(member.expression())
                        instanceof IdentifierTree owner)) {
            return false;
        }
        if (owner.symbol() == variable) {
            return true;
        }
        // Go's cipher modes take the block as their first argument, e.g. cipher.NewGCM(block).
        return "crypto/cipher".equals(owner.packageName())
                && call.arguments() != null
                && !call.arguments().isEmpty()
                && ExpressionUtils.skipParentheses(call.arguments().getFirst())
                        instanceof IdentifierTree block
                && block.symbol() == variable;
    }

    @Override
    public boolean isInitForVariable(Tree newClass, @Nonnull TraceSymbol<Symbol> variableSymbol) {
        // A reassigned symbol cannot identify a unique source.
        Symbol variable = variableSymbol.getSymbol();
        Tree value = variable == null ? null : variable.getSafeValue();
        return value != null
                && newClass instanceof FunctionInvocationWIthIdentifiersTree call
                && ExpressionUtils.skipParentheses(value) == call.invocation();
    }

    /**
     * Analyzes a function invocation expression for cryptographic patterns.
     *
     * @param functionInvocation the function invocation to analyze
     */
    private void analyseExpression(
            @Nonnull FunctionInvocationWIthIdentifiersTree functionInvocation) {

        DetectionRule<Tree> detectionRule = emitDetectionAndGetRule(functionInvocation);
        if (detectionRule == null) {
            return;
        }

        List<Tree> arguments = functionInvocation.arguments();
        if (arguments == null) {
            return;
        }

        int index = 0;
        for (Parameter<Tree> parameter : detectionRule.parameters()) {
            if (arguments.size() <= index) {
                index++;
                continue;
            }
            processParameter(
                    parameter,
                    arguments.get(index),
                    functionInvocation.blockTree(),
                    functionInvocation);
            index++;
        }
    }

    /**
     * Analyzes a composite literal (struct initialization) for cryptographic patterns.
     *
     * <p>This handles Go struct literals like {@code tls.Config{CipherSuites: [...], MinVersion:
     * tls.VersionTLS12}}. Each key-value pair is treated as a named parameter, matched by key name
     * rather than positional index.
     *
     * @param compositeLiteral the composite literal to analyze
     */
    private void analyseCompositeLiteral(@Nonnull CompositeLiteralWithBlockTree compositeLiteral) {

        DetectionRule<Tree> detectionRule = emitDetectionAndGetRule(compositeLiteral);
        if (detectionRule == null) {
            return;
        }

        for (Parameter<Tree> parameter : detectionRule.parameters()) {
            Tree field = compositeLiteral.fields().get(parameter.getParameterType());
            if (field != null) {
                processParameter(parameter, field, compositeLiteral.blockTree(), compositeLiteral);
            }
        }
    }

    /**
     * Emits the initial method detection and returns the detection rule for further parameter
     * processing. Returns null if the rule is a MethodDetectionRule (already fully handled).
     *
     * @param tree the matched tree (function invocation or composite literal)
     * @return the detection rule for parameter processing, or null if no further processing needed
     */
    @Nullable private DetectionRule<Tree> emitDetectionAndGetRule(@Nonnull Tree tree) {
        if (detectionStore.getDetectionRule().is(MethodDetectionRule.class)) {
            detectionStore.onReceivingNewDetection(new MethodDetection<>(tree, null));
            return null;
        }

        DetectionRule<Tree> detectionRule = (DetectionRule<Tree>) detectionStore.getDetectionRule();
        if (detectionRule.actionFactory() != null) {
            detectionStore.onReceivingNewDetection(new MethodDetection<>(tree, null));
        }
        return detectionRule;
    }

    /**
     * Processes a single parameter against an expression from either a function argument or a
     * composite literal key-value pair.
     *
     * <p>For {@link DetectableParameter}, resolves values and emits value detections. For
     * parameters with sub-detection rules, wraps the expression in the appropriate tree type and
     * dispatches to depending parameter handling.
     *
     * @param parameter the detection rule parameter
     * @param expression the expression to analyze (argument value or struct field value)
     * @param blockTree the enclosing block for context
     * @param parentTree the parent tree for value detection attribution
     */
    private void processParameter(
            @Nonnull Parameter<Tree> parameter,
            @Nonnull Tree expression,
            @Nonnull BlockTree blockTree,
            @Nonnull Tree parentTree) {

        if (parameter.is(DetectableParameter.class)) {
            DetectableParameter<Tree> detectableParameter = (DetectableParameter<Tree>) parameter;
            List<ResolvedValue<Object, Tree>> resolvedValues =
                    parentTree instanceof CompositeLiteralWithBlockTree
                            ? resolveFieldValues(expression, blockTree)
                            : resolveValuesInInnerScope(
                                    Object.class,
                                    expression,
                                    detectableParameter.getiValueFactory());
            if (resolvedValues.isEmpty()) {
                resolveValuesInOuterScope(expression, detectableParameter);
            } else {
                resolvedValues.stream()
                        .map(resolvedValue ->
                                new ValueDetection<>(
                                        resolvedValue, detectableParameter, parentTree, parentTree))
                        .forEach(detectionStore::onReceivingNewDetection);
            }
        } else if (!parameter.getDetectionRules().isEmpty()) {
            dispatchDependingParameter(parameter, expression, blockTree);
        }
    }

    /** A call returning an unknown setting is not a constant, even if one of its arguments is. */
    private List<ResolvedValue<Object, Tree>> resolveFieldValues(Tree expression, BlockTree block) {
        Tree value = GoArgumentTrace.fieldValue(expression, block).orElse(null);
        if (value instanceof CompositeLiteralTree literal) {
            return literal.elements().stream()
                    .flatMap(element -> resolveFieldValues(element, block).stream())
                    .toList();
        }
        if (value instanceof LiteralTree
                || (value instanceof MemberSelectTree member
                        && member.expression() instanceof IdentifierTree owner
                        && owner.packageName() != null
                        && !owner.packageName().isEmpty()
                        && !"UNKNOWN".equals(owner.packageName()))) {
            return resolveValuesInInnerScope(Object.class, value, null);
        }
        return List.of();
    }

    /**
     * Dispatches a depending parameter by wrapping the expression in the appropriate tree type.
     *
     * @param parameter the parameter with sub-detection rules
     * @param expression the expression to wrap and dispatch
     * @param blockTree the enclosing block for context
     */
    private void dispatchDependingParameter(
            @Nonnull Parameter<Tree> parameter,
            @Nonnull Tree expression,
            @Nonnull BlockTree blockTree) {
        Tree selected = expression;
        if (parameter.hasArgumentSelector()) {
            // Only the expression the rule selects as the producer supplies its dependencies.
            Optional<Tree> selection = parameter.selectArgument(expression);
            if (selection.isEmpty()) {
                return;
            }
            selected = selection.get();
        }
        Tree argument = GoArgumentTrace.wrap(selected, blockTree);
        detectionStore.onDetectedDependingParameter(
                parameter,
                argument,
                argument instanceof IdentifierWithBlockTree
                        ? DetectionStore.Scope.ENCLOSED_METHOD
                        : DetectionStore.Scope.EXPRESSION);
    }

    /**
     * Analyzes a function reference (MemberSelectTree) for cryptographic patterns.
     *
     * <p>This handles cases where a function is passed as a value without being invoked, such as
     * {@code sha256.New} being passed to {@code hmac.New(sha256.New, key)}. Function references
     * don't have arguments at the call site, so no parameter processing is needed.
     *
     * @param memberSelectTree the function reference to analyze
     */
    private void analyseExpressionForFunctionReference(@Nonnull MemberSelectTree memberSelectTree) {
        emitDetectionAndGetRule(memberSelectTree);
    }
}
