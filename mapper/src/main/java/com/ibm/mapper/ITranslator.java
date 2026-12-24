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
package com.ibm.mapper;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.RuleSetVersions;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.collections.AbstractAssetCollection;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public abstract class ITranslator<R, T, S, P> {

    public static final String UNKNOWN = "unknown";

    @Nullable private LibraryRange currentLibraryRange;
    @Nullable private String currentLibrary;

    /**
     * The translation method is responsible for translating the provided detection store. It
     * performs several important tasks within its implementation: <br>
     * retrieve the detection values, and for each value, a new issue is reported using the provided
     * rule, location, and string representation.
     * <li>Retrieves the file path of the root detection store. This allows the method to identify
     *     and retrieve the assets associated with the root detection values.
     * <li>Translates the detection values into asset values using the provided rootDetectionStore.
     *     The resulting assets are stored in a new List<INode> called rootAssetValues.
     * <li>Handles any child detection stores by recursively traversing the detection store
     *     hierarchy. This ensures that all relevant assets are accounted for during the translation
     *     process.
     * <li>Prints the node tree based on the translated detection values. This allows developers to
     *     visualize the structure and relationships between different nodes in the system.
     * <li>Finally, returns the rootAssetValues list as the output of the method. This allows other
     *     parts of the program to use the translated detection values for further processing or
     *     analysis. <br>
     */
    @Nonnull
    public List<INode> translate(@Nonnull DetectionStore<R, T, S, P> rootDetectionStore) {
        final Traverser<R, T, S, P> traverser =
                new Traverser<>(rootDetectionStore, this::translateStore);
        return traverser.translate();
    }

    /**
     * Translators build locations through this, not {@link #getDetectionContextFrom}, so every
     * language attaches the detecting rule set's library and range. Both are only known while
     * {@link #translate(DetectionStore)} translates a store.
     */
    @Nullable protected final DetectionLocation locationOf(@Nonnull T location, @Nonnull String filePath) {
        final DetectionLocation detectionLocation =
                getDetectionContextFrom(location, currentLibrary, filePath);
        if (detectionLocation == null || currentLibraryRange == null) {
            return detectionLocation;
        }
        return detectionLocation.withLibraryRange(currentLibraryRange);
    }

    @Nonnull
    private Map<Integer, List<INode>> translateStore(@Nonnull DetectionStore<R, T, S, P> store) {
        final LibraryRange previousRange = currentLibraryRange;
        final String previousLibrary = currentLibrary;
        final RuleSetVersions versions = RuleSets.versionsOfRule(store.getDetectionRule());
        currentLibraryRange = LibraryRange.of(versions).orElse(null);
        currentLibrary = versions.libraryId().orElse(null);
        try {
            return translateValues(store);
        } finally {
            currentLibraryRange = previousRange;
            currentLibrary = previousLibrary;
        }
    }

    @Nonnull
    private Map<Integer, List<INode>> translateValues(@Nonnull DetectionStore<R, T, S, P> store) {
        final String filePath = store.getScanContext().getRelativePath();
        final DetectionContext context = store.getDetectionValueContext();

        final Map<Integer, List<INode>> nodes = new HashMap<>();
        store.getActionValue()
                .ifPresent(actionValue -> {
                    final Optional<INode> translatedNode =
                            this.translate(actionValue, context, filePath);
                    translatedNode.ifPresent(node -> {
                        final List<INode> newNodes = new ArrayList<>();
                        newNodes.add(node);
                        nodes.put(-1, newNodes);
                    });
                });
        store.detectionValuesForEachParameter((id, values) -> {
            final List<INode> translatedNodesForId = new ArrayList<>();
            for (IValue<T> value : values) {
                final Optional<INode> translatedNode = this.translate(value, context, filePath);
                translatedNode.ifPresent(translatedNodesForId::add);
            }
            // to get the list for the key, or create a new one if it doesn't exist and add
            // additional nodes
            nodes.computeIfAbsent(id, n -> new ArrayList<>()).addAll(translatedNodesForId);
        });
        return nodes;
    }

    @Nonnull
    protected abstract Optional<INode> translate(
            @Nonnull IValue<T> value,
            @Nonnull DetectionContext detectionValueContext,
            @Nonnull final String filePath);

    @Nullable protected abstract DetectionLocation getDetectionContextFrom(
            @Nonnull T location, @Nullable final String library, @Nonnull String filePath);

    /*
     * private traverser
     */
    static class Traverser<R, T, S, P> {
        @Nonnull final DetectionStore<R, T, S, P> rootDetectionStore;
        @Nonnull final List<INode> newRoots = new ArrayList<>();
        @Nonnull final Function<DetectionStore<R, T, S, P>, Map<Integer, List<INode>>> translator;

        public Traverser(
                @Nonnull DetectionStore<R, T, S, P> rootDetectionStore,
                @Nonnull
                        Function<DetectionStore<R, T, S, P>, Map<Integer, List<INode>>>
                                translator) {
            this.rootDetectionStore = rootDetectionStore;
            this.translator = translator;
        }

        @Nonnull
        public List<INode> translate() {
            final Map<Integer, List<INode>> rootNodes = translator.apply(rootDetectionStore);
            travers(rootDetectionStore, rootNodes);
            final List<INode> translatedRootNodes =
                    new ArrayList<>(rootNodes.values().stream().flatMap(List::stream).toList());
            translatedRootNodes.addAll(newRoots);
            return translatedRootNodes;
        }

        private void travers(
                @Nonnull DetectionStore<R, T, S, P> store,
                @Nonnull Map<Integer, List<INode>> parentNodes) {
            store.getChildrenForMethod()
                    .forEach(child -> translateAndAppend(-1, child, parentNodes));
            store.childrenForEachParameter((id, children) -> {
                for (DetectionStore<R, T, S, P> child : children) {
                    translateAndAppend(id, child, parentNodes);
                }
            });
        }

        private void translateAndAppend(
                int id,
                @Nonnull DetectionStore<R, T, S, P> child,
                @Nonnull Map<Integer, List<INode>> mapOfParentNodes) {

            Map<Integer, List<INode>> nodes = translator.apply(child);
            // collect nodes and add to parent
            final List<INode> newNodesCollection =
                    nodes.values().stream().flatMap(List::stream).toList();

            if (!newNodesCollection.isEmpty()) {
                Optional.ofNullable(mapOfParentNodes.get(id))
                        .ifPresentOrElse(
                                parentNodes -> this.append(parentNodes, newNodesCollection),
                                () -> {
                                    // no parent node with related id
                                    if (mapOfParentNodes.isEmpty()) {
                                        mapOfParentNodes.put(
                                                -1, newNodesCollection); // add node as main
                                    } else {
                                        mapOfParentNodes.values().stream()
                                                .findFirst()
                                                .ifPresent(parentNodes ->
                                                        this.append(
                                                                parentNodes, newNodesCollection));
                                    }
                                });
            }

            if (nodes.isEmpty()) {
                nodes = mapOfParentNodes;
            }
            // next iteration
            travers(child, nodes);
        }

        /** RSA can already have placed an earlier candidate under its OAEP padding. */
        @Nonnull
        private static INode existingChildOwner(@Nonnull INode parent, @Nonnull INode child) {
            if (parent instanceof RSA
                    && parent.is(PublicKeyEncryption.class)
                    && parent.getChildren().get(Padding.class) instanceof OAEP padding
                    && padding.getChildren().containsKey(child.getKind())) {
                return padding;
            }
            return parent;
        }

        private void appendAlternative(
                @Nonnull INode parent,
                @Nonnull INode owner,
                @Nonnull INode existing,
                @Nonnull INode candidate) {
            // Only a detected value can replace an existing value or start a new tree.
            if (candidate.getOrigin() != NodeOrigin.DETECTED) {
                return;
            }

            // Nested OAEP parameters can have the same name but different digests.
            final boolean same =
                    owner == parent
                            ? existing.asString().equals(candidate.asString())
                            : existing.hasSameStructureAs(candidate);
            if (same) {
                return;
            }

            // Keep both detections, replacing the parameter at its original depth in the copy.
            if (existing.getOrigin() == NodeOrigin.DETECTED) {
                final INode alternative = parent.deepCopy();
                existingChildOwner(alternative, candidate).put(candidate);
                newRoots.add(alternative);
                return;
            }

            // Override a default or enriched value without changing a shared padding.
            if (owner == parent) {
                parent.put(candidate);
            } else {
                final INode copy = owner.deepCopy();
                copy.put(candidate);
                parent.put(copy);
            }
        }

        private void append(
                @Nonnull List<INode> parentNodes, @Nonnull List<INode> newNodesCollection) {

            final List<INode> copyParentNodes = List.copyOf(parentNodes); // copy of references
            for (INode parentNode : copyParentNodes) {
                newNodesCollection.forEach(childNode -> {
                    final INode owner = existingChildOwner(parentNode, childNode);
                    Optional<INode> existingNodeOpt = owner.hasChildOfType(childNode.getKind());
                    if (existingNodeOpt.isPresent()) {
                        INode existingNode = existingNodeOpt.get();
                        /* Special case of multiple mergeable asset collections of the same type: we merge them */
                        if (childNode instanceof AbstractAssetCollection<?> addedCollectionNode
                                && existingNode
                                        instanceof AbstractAssetCollection<?> existingCollectionNode
                                && addedCollectionNode.isMergeable()
                                /* this condition ensures that both nodes have the same *exact* class */
                                && addedCollectionNode
                                        .getClass()
                                        .equals(existingCollectionNode.getClass())) {

                            @SuppressWarnings("unchecked")
                            AbstractAssetCollection<INode> existingColl =
                                    (AbstractAssetCollection<INode>) existingCollectionNode;
                            @SuppressWarnings("unchecked")
                            AbstractAssetCollection<INode> addedColl =
                                    (AbstractAssetCollection<INode>) addedCollectionNode;

                            List<INode> mergedCollection =
                                    new ArrayList<>(existingColl.getCollection());
                            mergedCollection.addAll(addedColl.getCollection());

                            AbstractAssetCollection<INode> mergedCollectionNode =
                                    existingColl.createMerged(mergedCollection);

                            addedColl.getChildren().values().forEach(mergedCollectionNode::put);
                            existingColl.getChildren().values().forEach(mergedCollectionNode::put);

                            parentNode.put(mergedCollectionNode);
                        } else if (existingNode.is(childNode.getKind())) {
                            appendAlternative(parentNode, owner, existingNode, childNode);
                        }
                    } else {
                        parentNode.put(childNode);
                    }
                });
            }
        }
    }
}
