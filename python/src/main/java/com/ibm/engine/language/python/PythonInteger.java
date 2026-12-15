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

import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.python.api.tree.BinaryExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.NumericLiteral;
import org.sonar.plugins.python.api.tree.UnaryExpression;

/** Evaluates only constant integer expressions representable by the detection model. */
final class PythonInteger {
    // Bound total work even when aliases repeatedly refer to the same subexpression.
    private int remaining = 64;

    @Nonnull
    static Optional<Integer> evaluate(@Nonnull Expression expression) {
        try {
            return Optional.ofNullable(new PythonInteger().value(expression));
        } catch (NumberFormatException | ArithmeticException invalid) {
            return Optional.empty();
        }
    }

    @Nullable private Integer value(@Nonnull Expression expression) {
        if (--remaining < 0) {
            return null;
        }
        Expression source = PythonExpressionResolver.traceVariable(expression).orElse(null);
        if (source instanceof NumericLiteral literal) {
            return PythonSemantic.literalType(literal).is("int")
                    ? Math.toIntExact(literal.valueAsLong())
                    : null;
        }
        if (source instanceof UnaryExpression unary) {
            Integer operand = value(unary.expression());
            if (operand == null) {
                return null;
            }
            return switch (unary.operator().value()) {
                case "+" -> operand;
                case "-" -> Math.negateExact(operand);
                default -> null;
            };
        }
        if (source instanceof BinaryExpression binary) {
            Integer left = value(binary.leftOperand());
            Integer right = value(binary.rightOperand());
            if (left != null && right != null) {
                return calculate(left, binary.operator().value(), right);
            }
        }
        return null;
    }

    @Nullable static Integer calculate(int left, @Nonnull String operator, int right) {
        return switch (operator) {
            case "+" -> Math.addExact(left, right);
            case "-" -> Math.subtractExact(left, right);
            case "*" -> Math.multiplyExact(left, right);
            case "//" -> Math.toIntExact(Math.floorDiv((long) left, right));
            case "%" -> Math.floorMod(left, right);
            case "&" -> left & right;
            case "|" -> left | right;
            case "^" -> left ^ right;
            case ">>" -> right >= 0 && right < 32 ? left >> right : null;
            case "<<" -> right >= 0 && right < 32 ? Math.toIntExact((long) left << right) : null;
            case "**" -> {
                if (right < 0 || right > 31) {
                    yield null;
                }
                int result = 1;
                for (int i = 0; i < right; i++) {
                    result = Math.multiplyExact(result, left);
                }
                yield result;
            }
            default -> null;
        };
    }
}
