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
package com.ibm.engine.language.java;

import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.plugins.java.api.cfg.ControlFlowGraph;
import org.sonar.plugins.java.api.cfg.ControlFlowGraph.Block;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.AssignmentExpressionTree;
import org.sonar.plugins.java.api.tree.ExpressionTree;
import org.sonar.plugins.java.api.tree.IdentifierTree;
import org.sonar.plugins.java.api.tree.MethodTree;
import org.sonar.plugins.java.api.tree.Tree;
import org.sonar.plugins.java.api.tree.VariableTree;

/** Finds a local's last write only when all paths to a read agree on that write. */
final class JavaLocalAssignment {
    private JavaLocalAssignment() {}

    @Nullable static ExpressionTree valueAt(@Nonnull IdentifierTree read) {
        // Unsupported syntax or incomplete code can prevent SonarJava from building a graph.
        MethodTree method = JavaTreeUtils.getEnclosingMethod(read);
        ControlFlowGraph graph;
        try {
            graph = method == null ? null : method.cfg();
        } catch (UnsupportedOperationException | IllegalStateException e) {
            return null;
        }
        if (graph == null) {
            return null;
        }

        // Only writes before the read count on the current pass through its block.
        for (Block block : graph.blocks()) {
            List<Tree> elements = block.elements();
            int index = elements.indexOf(read);
            if (index >= 0) {
                ExpressionTree value = lastWrite(elements.subList(0, index), read.symbol());
                return value != null
                        ? value
                        : incomingValue(block, graph.entryBlock(), read.symbol());
            }
        }
        return null;
    }

    @Nullable private static ExpressionTree incomingValue(Block start, Block entry, Symbol symbol) {
        // A loop may reach the read again via a write later in the same block.
        ArrayDeque<Block> pending = new ArrayDeque<>();
        pending.add(start);
        Set<Block> visited = new HashSet<>();
        ExpressionTree candidate = null;

        // Walk backwards until the first write on each path, visiting each full block once.
        while (!pending.isEmpty()) {
            Block block = pending.remove();
            // A method can start inside a loop. The first iteration has no previous write.
            if (block == entry || block.predecessors().isEmpty()) {
                return null;
            }
            for (Block previous : block.predecessors()) {
                // An exception may have left the block before its last assignment ran.
                if (previous.exceptions().contains(block)) {
                    return null;
                }
                if (!visited.add(previous)) {
                    continue;
                }

                // Distinct reaching writes are ambiguous even if only one matches a rule.
                ExpressionTree value = lastWrite(previous.elements(), symbol);
                if (value == null) {
                    pending.add(previous);
                } else if (candidate != null) {
                    return null;
                } else {
                    candidate = value;
                }
            }
        }
        return candidate;
    }

    @Nullable private static ExpressionTree lastWrite(List<Tree> elements, Symbol symbol) {
        for (Tree element : elements.reversed()) {
            if (element instanceof VariableTree declaration
                    && symbol.equals(declaration.symbol())) {
                return declaration.initializer();
            }
            if (element instanceof AssignmentExpressionTree assignment
                    && JavaTreeUtils.extractIdentifierSymbol(assignment.variable())
                            .filter(symbol::equals)
                            .isPresent()) {
                // A compound assignment, such as +=, does not store its right-hand side.
                return assignment.is(Tree.Kind.ASSIGNMENT) ? assignment.expression() : assignment;
            }
        }
        return null;
    }
}
