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
package com.ibm.mapper.reorganizer.rules;

import com.ibm.mapper.ITranslator;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PrivateKey;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.Property;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Functionality;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.UsualPerformActions;
import com.ibm.mapper.reorganizer.builder.ReorganizerRuleBuilder;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.LinkedList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class SignatureReorganizer {

    private SignatureReorganizer() {
        // private
    }

    @Nonnull
    public static final IReorganizerRule MERGE_UNKNOWN_SIGNATURE_PARENT_AND_CHILD =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("MERGE_SIGNATURE_UNKNOWN_PARENT_AND_CHILD")
                    .forNodeKind(Signature.class)
                    .forNodeValue(ITranslator.UNKNOWN)
                    .includingChildren(
                            List.of(
                                    new ReorganizerRuleBuilder()
                                            .createReorganizerRule()
                                            .forNodeKind(Signature.class)
                                            .noAction()))
                    .perform(
                            UsualPerformActions.performMergeParentAndChildOfSameKind(
                                    Signature.class));

    @Nonnull
    /**
     * Re-roots a signing operation that arrived as a bare {@code Sign} onto the algorithm it
     * performs.
     *
     * <p>A rule whose root value is the act of signing rather than an algorithm produces a tree
     * headed by a {@link Sign}, with the digest and the padding beneath it. Nothing downstream can
     * use that shape: {@code CBOMOutputFile.add} knows only algorithms, keys, protocols, cipher
     * suites and four length properties, so it replaces such a root by its children -- the padding
     * is a {@code Property} and disappears, and the digest becomes a component reported as a
     * digest. {@code InventoryRule.report} raises no issue at all, because it reports only a root
     * that is an algorithm, a protocol or a key. The signing operation is therefore invisible in
     * both outputs.
     *
     * <p>What the algorithm is follows from the padding, where there is one: {@code
     * RSASignaturePadding} exists only for RSA, so {@code PKCS1} gives RSA with PKCS#1 v1.5 and
     * {@code PSS} gives RSASSA-PSS. Without a padding the algorithm is not knowable from the call
     * -- it is whatever the key happens to be -- so nothing is invented: the digest becomes the
     * root instead and carries the {@code Sign}, which at least records that this digest is used to
     * sign. A tree with neither is left alone.
     */
    public static final IReorganizerRule ROOT_SIGN_ONTO_ITS_ALGORITHM =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("ROOT_SIGN_ONTO_ITS_ALGORITHM")
                    .forNodeKind(Sign.class)
                    .withDetectionCondition((node, parent, roots) ->
                            parent == null
                                    && (node.hasChildOfType(MessageDigest.class).isPresent()
                                            || node.hasChildOfType(Padding.class).isPresent()))
                    .perform((node, parent, roots) -> {
                        final INode padding = node.hasChildOfType(Padding.class).orElse(null);
                        final INode digest = node.hasChildOfType(MessageDigest.class).orElse(null);
                        // Sign is a Functionality, hence a Property, which is where
                        // getDetectionContext lives.
                        final DetectionLocation location = ((Property) node).getDetectionContext();

                        final Algorithm scheme = rsaSignatureScheme(padding, location);
                        final INode replacement;
                        if (scheme != null) {
                            replacement = scheme;
                        } else if (digest != null) {
                            replacement = digest;
                        } else {
                            return null;
                        }

                        if (digest != null && replacement != digest) {
                            replacement.put(digest);
                        }
                        // RSAssaPSS states the scheme, which is not a padding of its own.
                        if (scheme != null && !(scheme instanceof RSAssaPSS)) {
                            replacement.put(padding);
                        }
                        replacement.put(new Sign(location));

                        final List<INode> newRoots = new LinkedList<>(roots);
                        newRoots.remove(node);
                        newRoots.add(replacement);
                        return newRoots;
                    });

    /**
     * Names the scheme of an RSA algorithm that a padding and its use make a signature, as {@link
     * #ROOT_SIGN_ONTO_ITS_ALGORITHM} does for a tree rooted at the signing operation.
     *
     * <p>JCA and Bouncy Castle name the RSA signature scheme. .NET and OpenSSL pass a padding to
     * the signing call instead, so their RSA node is an encryption algorithm with a padding and a
     * sign or verify operation, which a key may hold instead of the algorithm. Lift the padding
     * onto the algorithm first, with {@code PaddingReorganizer.movePaddingToAlgorithm}.
     *
     * <p>A PSS padding names RSASSA-PSS on its own, because PSS only signs. PKCS1 pads encryption
     * as well, so it names a PKCS#1 v1.5 signature only when the algorithm or its key signs or
     * verifies and does nothing else. The digest the operations agree on moves onto the scheme,
     * where every other translation keeps the signature digest.
     */
    @Nonnull
    public static final IReorganizerRule RSA_PADDING_NAMES_SIGNATURE_SCHEME =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("RSA_PADDING_NAMES_SIGNATURE_SCHEME")
                    .forNodeKind(PublicKeyEncryption.class)
                    .withDetectionCondition((node, parent, roots) -> {
                        if (!(node instanceof RSA rsa)) {
                            return false;
                        }
                        final Algorithm scheme =
                                rsaSignatureScheme(
                                        rsa.hasChildOfType(Padding.class).orElse(null),
                                        rsa.getDetectionContext());
                        if (scheme == null) {
                            return false;
                        }
                        if (scheme instanceof RSAssaPSS) {
                            // PSS only signs, so the padding alone names the scheme.
                            return true;
                        }
                        // The algorithm and, when a key holds it, the key carry the operations.
                        final List<INode> holders =
                                parent instanceof Key ? List.of(node, parent) : List.of(node);
                        final boolean signs =
                                holders.stream()
                                        .anyMatch(holder ->
                                                holder.hasChildOfType(Sign.class).isPresent()
                                                        || holder.hasChildOfType(Verify.class)
                                                                .isPresent());
                        final boolean otherUse =
                                holders.stream()
                                        .anyMatch(holder ->
                                                Stream.of(
                                                                Encrypt.class,
                                                                Decrypt.class,
                                                                Encapsulate.class,
                                                                Decapsulate.class)
                                                        .anyMatch(use ->
                                                                holder.hasChildOfType(use)
                                                                        .isPresent()));
                        return signs && !otherUse;
                    })
                    .perform((node, parent, roots) -> {
                        final Algorithm scheme =
                                Objects.requireNonNull(
                                        rsaSignatureScheme(
                                                node.hasChildOfType(Padding.class).orElse(null),
                                                ((RSA) node).getDetectionContext()));
                        // Each scheme carries its own OID, or receives it from the enricher.
                        // RSAssaPSS states the scheme, which is not a padding of its own.
                        node.getChildren().values().stream()
                                .filter(child -> !(child instanceof Oid))
                                .filter(child ->
                                        !(scheme instanceof RSAssaPSS) || !child.is(Padding.class))
                                .forEach(scheme::put);

                        // Move the digest the sign and verify operations agree on to the scheme.
                        final List<INode> operations =
                                Stream.concat(
                                                Stream.of(scheme),
                                                parent instanceof Key
                                                        ? Stream.of(parent)
                                                        : Stream.empty())
                                        .flatMap(holder ->
                                                Stream.of(Sign.class, Verify.class)
                                                        .map(holder::hasChildOfType)
                                                        .flatMap(Optional::stream))
                                        .toList();
                        final List<INode> digests =
                                operations.stream()
                                        .map(operation ->
                                                operation.hasChildOfType(MessageDigest.class))
                                        .flatMap(Optional::stream)
                                        .toList();
                        if (scheme.hasChildOfType(MessageDigest.class).isEmpty()
                                && !digests.isEmpty()
                                && digests.stream().map(INode::asString).distinct().count() == 1) {
                            scheme.put(digests.getFirst());
                            operations.forEach(
                                    operation -> operation.removeChildOfType(MessageDigest.class));
                        }

                        if (parent == null) {
                            final List<INode> newRoots = new LinkedList<>(roots);
                            newRoots.replaceAll(root -> root == node ? scheme : root);
                            return newRoots;
                        }
                        parent.removeChildOfType(node.getKind());
                        parent.put(scheme);
                        return roots;
                    });

    /**
     * The RSA signature scheme a padding names, or {@code null}. {@code PSS} and {@code PKCS1} are
     * the signature paddings, which exist only for RSA: PSS gives RSASSA-PSS and PKCS1 gives RSA
     * with PKCS#1 v1.5.
     */
    @Nullable private static Algorithm rsaSignatureScheme(
            @Nullable INode padding, @Nonnull DetectionLocation location) {
        if (padding == null) {
            return null;
        }
        return switch (padding.asString()) {
            case "PSS" -> new RSAssaPSS(location);
            case "PKCS1" -> new RSA(Signature.class, location);
            default -> null;
        };
    }

    public static final IReorganizerRule MERGE_SIGNATURE_PARENT_AND_CHILD =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("MERGE_SIGNATURE_PARENT_AND_CHILD")
                    .forNodeKind(Signature.class)
                    .withDetectionCondition((node, parent, roots) ->
                            node.hasChildOfType(Signature.class).isPresent())
                    .perform(
                            UsualPerformActions.performMergeParentAndChildOfSameKind(
                                    Signature.class));

    @Nonnull
    public static final IReorganizerRule MERGE_SIGNATURE_WITH_PKE_UNDER_PRIVATE_KEY =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("MERGE_SIGNATURE_WITH_PKE_UNDER_PRIVATE_KEY")
                    .forNodeKind(PrivateKey.class)
                    .withDetectionCondition((node, parent, roots) ->
                            node.hasChildOfType(PublicKeyEncryption.class).isPresent()
                                    && node.hasChildOfType(Signature.class).isPresent())
                    .perform((node, parent, roots) -> {
                        final Optional<INode> pke = node.hasChildOfType(PublicKeyEncryption.class);
                        final Optional<INode> s = node.hasChildOfType(Signature.class);
                        if (pke.isPresent() && s.isPresent()) {
                            pke.get()
                                    .hasChildOfType(EllipticCurve.class)
                                    .ifPresent(e -> s.get().put(e));
                            node.removeChildOfType(pke.get().getKind());
                        }
                        return roots;
                    });

    @Nonnull
    public static final IReorganizerRule MOVE_PSS_FROM_UNDER_SIGN_FUNCTION_TO_UNDER_KEY =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("MOVE_PSS_FROM_UNDER_SIGN_FUNCTION_TO_UNDER_KEY")
                    .forNodeKind(PrivateKey.class)
                    .withDetectionCondition((node, parent, roots) -> {
                        final Optional<INode> func = node.hasChildOfType(Sign.class);
                        return func.filter(iNode ->
                                        node.hasChildOfType(PublicKeyEncryption.class).isPresent()
                                                && iNode.hasChildOfType(
                                                                ProbabilisticSignatureScheme.class)
                                                        .isPresent())
                                .isPresent();
                    })
                    .perform((node, parent, roots) -> {
                        final Optional<INode> func = node.hasChildOfType(Sign.class);
                        if (func.isPresent()) {
                            func.get()
                                    .hasChildOfType(ProbabilisticSignatureScheme.class)
                                    .ifPresent(pss -> {
                                        node.put(pss);
                                        func.get()
                                                .removeChildOfType(
                                                        ProbabilisticSignatureScheme.class);
                                    });
                            // move as child of PSS
                            func.get()
                                    .hasChildOfType(MessageDigest.class)
                                    .ifPresent(digest -> {
                                        node.hasChildOfType(ProbabilisticSignatureScheme.class)
                                                .ifPresent(pss -> pss.put(digest));
                                        func.get().removeChildOfType(MessageDigest.class);
                                    });
                            node.hasChildOfType(PublicKeyEncryption.class)
                                    .ifPresent(n -> node.removeChildOfType(n.getKind()));
                        }
                        return roots;
                    });

    @Nonnull
    public static final IReorganizerRule MAKE_RSA_TO_SIGNATURE =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule("MAKE_RSA_TO_SIGNATURE")
                    .forNodeKind(PrivateKey.class)
                    .withDetectionCondition((node, parent, roots) ->
                            node.hasChildOfType(PublicKeyEncryption.class)
                                    .filter(iNode ->
                                            node.hasChildOfType(Sign.class).isPresent()
                                                    && iNode instanceof RSA)
                                    .isPresent())
                    .perform((node, parent, roots) -> {
                        final Optional<INode> pke = node.hasChildOfType(PublicKeyEncryption.class);
                        if (pke.isPresent() && pke.get() instanceof RSA rsa) {
                            node.put(new RSA(Signature.class, rsa));
                            node.removeChildOfType(pke.get().getKind());
                        }
                        return roots;
                    });

    @Nonnull
    public static IReorganizerRule moveNodesFromUnderFunctionalityUnderNode(
            @Nonnull Class<? extends Functionality> functionalityClazz,
            @Nonnull Class<? extends INode> underNodeClazz) {
        return new ReorganizerRuleBuilder()
                .createReorganizerRule("MOVE_NODES_FROM_UNDER_FUNCTIONALITY_UNDER_NODE")
                .forNodeKind(functionalityClazz)
                .withDetectionCondition((node, parent, roots) -> {
                    if (parent != null) {
                        return parent.hasChildOfType(underNodeClazz).isPresent();
                    }
                    return false;
                })
                .perform((node, parent, roots) -> {
                    Optional.ofNullable(parent)
                            .flatMap(p -> p.hasChildOfType(underNodeClazz))
                            .ifPresent(n -> moveChildren(node, n));
                    return null;
                });
    }

    @Nonnull
    public static IReorganizerRule moveFunctionalityUnderChildNode(
            @Nonnull Class<? extends Functionality> functionalityClazz,
            @Nonnull Class<? extends INode> childNodeClazz) {
        return new ReorganizerRuleBuilder()
                .createReorganizerRule("MOVE_FUNCTIONALITY_UNDER_CHILD_NODE")
                .forNodeKind(functionalityClazz)
                .withDetectionCondition((node, parent, roots) ->
                        parent == null && node.hasChildOfType(childNodeClazz).isPresent())
                .perform((node, parent, roots) -> {
                    Optional<INode> childOpt = node.hasChildOfType(childNodeClazz);
                    if (childOpt.isPresent()) {
                        INode child = childOpt.get();
                        // Remove the child from under the functionality
                        node.removeChildOfType(childNodeClazz);
                        // Put the functionality under the child
                        child.put(node);
                        // Replace the functionality with the child in roots
                        List<INode> newRoots = new LinkedList<>(roots);
                        newRoots.replaceAll(r -> r == node ? child : r);
                        return newRoots;
                    }
                    return roots;
                });
    }

    @Nonnull
    public static IReorganizerRule moveNodesFromUnderFunctionalityUnderParent(
            @Nonnull Class<? extends Functionality> functionalityClazz,
            @Nonnull Class<? extends INode> parentNodeClazz) {
        return new ReorganizerRuleBuilder()
                .createReorganizerRule("MOVE_NODES_FROM_UNDER_FUNCTIONALITY_UNDER_PARENT")
                .forNodeKind(functionalityClazz)
                .withDetectionCondition((node, parent, roots) -> {
                    if (parent != null) {
                        return parent.is(parentNodeClazz);
                    }
                    return false;
                })
                .perform((node, parent, roots) -> {
                    Optional.ofNullable(parent).ifPresent(p -> moveChildren(node, p));
                    return null;
                });
    }

    /** Moves every child of {@code from} to {@code to}, iterating over a copy of the children. */
    private static void moveChildren(@Nonnull INode from, @Nonnull INode to) {
        for (INode child : List.copyOf(from.getChildren().values())) {
            to.put(child);
            from.removeChildOfType(child.getKind());
        }
    }
}
