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
package com.ibm.enricher;

import com.ibm.engine.rule.IBundle;
import com.ibm.enricher.algorithm.AESEnricher;
import com.ibm.enricher.algorithm.AbstractAssetCollectionEnricher;
import com.ibm.enricher.algorithm.DESEnricher;
import com.ibm.enricher.algorithm.DHEnricher;
import com.ibm.enricher.algorithm.DSAEnricher;
import com.ibm.enricher.algorithm.HMACEnricher;
import com.ibm.enricher.algorithm.KEMEnricher;
import com.ibm.enricher.algorithm.PBES1Enricher;
import com.ibm.enricher.algorithm.PBKDF2Enricher;
import com.ibm.enricher.algorithm.RSAEnricher;
import com.ibm.enricher.algorithm.RSAoaepEnricher;
import com.ibm.enricher.algorithm.RSAssaPSSEnricher;
import com.ibm.enricher.algorithm.SHA2Enricher;
import com.ibm.enricher.algorithm.SHA3Enricher;
import com.ibm.enricher.algorithm.SignatureEnricher;
import com.ibm.enricher.algorithm.TagOrDigestEnricher;
import com.ibm.enricher.key.SecretKeyEnricher;
import com.ibm.mapper.model.INode;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;

/** Applies bundle-specific rules before shared enrichment. */
public final class Enricher {
    @Nonnull private static final Map<String, List<IEnricher>> BUNDLE_ENRICHERS = Map.of();

    @Nonnull
    private static final List<IEnricher> SHARED_ENRICHERS =
            List.of(
                    new AESEnricher(),
                    new DESEnricher(),
                    new RSAEnricher(),
                    new DHEnricher(),
                    new DSAEnricher(),
                    new SHA2Enricher(),
                    new SHA3Enricher(),
                    new HMACEnricher(),
                    new PBKDF2Enricher(),
                    new PBES1Enricher(),
                    new RSAssaPSSEnricher(),
                    new RSAoaepEnricher(),
                    new SignatureEnricher(),
                    new TagOrDigestEnricher(),
                    new KEMEnricher(),
                    new SecretKeyEnricher());

    /** Enriches each tree, falling back to the supplied bundle where no location is available. */
    @Nonnull
    public List<INode> enrich(@Nonnull IBundle bundle, @Nonnull Collection<? extends INode> nodes) {
        return enrich(bundle, nodes, BUNDLE_ENRICHERS);
    }

    @Nonnull
    List<INode> enrich(
            @Nonnull IBundle bundle,
            @Nonnull Collection<? extends INode> nodes,
            @Nonnull Map<String, List<IEnricher>> bundleEnrichers) {
        return nodes.stream().map(node -> enrichTree(bundle, node, bundleEnrichers)).toList();
    }

    @Nonnull
    private INode enrichTree(
            @Nonnull IBundle inheritedBundle,
            @Nonnull INode node,
            @Nonnull Map<String, List<IEnricher>> bundleEnrichers) {
        // Use the node's bundle when the tree combines findings from different libraries.
        final IBundle bundle = node.getBundle().orElse(inheritedBundle);
        final INode enriched = enrichNode(bundle, node, bundleEnrichers);

        // Traverse collection members with the same bundle context.
        AbstractAssetCollectionEnricher.enrichMembers(
                enriched, member -> enrichTree(bundle, member, bundleEnrichers));

        // Reattach ordinary children after enrichment, which may change their kinds.
        final Collection<INode> enrichedChildren = new ArrayList<>();
        final Collection<INode> markForRemoval = new ArrayList<>();
        for (final INode child : enriched.getChildren().values()) {
            final INode enrichedChild = enrichTree(bundle, child, bundleEnrichers);
            if (!child.is(enrichedChild.getKind())) {
                markForRemoval.add(child);
            }
            enrichedChildren.add(enrichedChild);
        }

        enrichedChildren.forEach(enriched::put);
        markForRemoval.forEach(child -> enriched.removeChildOfType(child.getKind()));
        return enriched;
    }

    @Nonnull
    private INode enrichNode(
            @Nonnull IBundle bundle,
            @Nonnull INode node,
            @Nonnull Map<String, List<IEnricher>> bundleEnrichers) {
        // Apply library-specific corrections before deriving shared properties like OIDs.
        for (final IEnricher enricher :
                bundleEnrichers.getOrDefault(bundle.getIdentifier(), List.of())) {
            node = enricher.enrich(node);
        }

        // Apply shared enrichment for every bundle.
        for (final IEnricher enricher : SHARED_ENRICHERS) {
            node = enricher.enrich(node);
        }
        return node;
    }
}
