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

import com.ibm.enricher.algorithm.AESEnricher;
import com.ibm.enricher.algorithm.AbstractAssetCollectionEnricher;
import com.ibm.enricher.algorithm.HMACEnricher;
import com.ibm.enricher.algorithm.KEMEnricher;
import com.ibm.enricher.algorithm.PBES1Enricher;
import com.ibm.enricher.algorithm.PBKDF2Enricher;
import com.ibm.enricher.algorithm.RSAoaepEnricher;
import com.ibm.enricher.algorithm.RSAssaPSSEnricher;
import com.ibm.enricher.algorithm.SHA2Enricher;
import com.ibm.enricher.algorithm.SHA3Enricher;
import com.ibm.enricher.algorithm.SignatureEnricher;
import com.ibm.enricher.algorithm.TagOrDigestEnricher;
import com.ibm.enricher.algorithm.jca.JcaTripleDesKeyEnricher;
import com.ibm.enricher.algorithm.nimbus.NimbusSignatureEnricher;
import com.ibm.enricher.algorithm.pyca.PycaAesXtsEnricher;
import com.ibm.enricher.algorithm.pycryptodome.PyCryptodomeHmacEnricher;
import com.ibm.enricher.algorithm.pycryptodome.PyCryptodomeKeyAgreementEnricher;
import com.ibm.enricher.key.SecretKeyEnricher;
import com.ibm.mapper.model.EnrichmentHints;
import com.ibm.mapper.model.INode;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;

/** Applies library-specific rules before shared enrichment. */
public final class Enricher {
    /** Keyed by the library id a rule set declares in {@code @LibraryVersions}. */
    @Nonnull
    private static final Map<String, List<IEnricher>> LIBRARY_ENRICHERS =
            Map.of(
                    "jdk", List.of(new JcaTripleDesKeyEnricher()),
                    "nimbus-jose-jwt", List.of(new NimbusSignatureEnricher()),
                    "cryptography", List.of(new PycaAesXtsEnricher()),
                    "pycryptodome",
                            List.of(
                                    new PyCryptodomeHmacEnricher(),
                                    new PyCryptodomeKeyAgreementEnricher()));

    @Nonnull
    private static final List<IEnricher> SHARED_ENRICHERS =
            List.of(
                    new AESEnricher(),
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

    /**
     * Enriches each tree, falling back to the supplied library where a node records none, e.g. a
     * collection without a location.
     */
    @Nonnull
    public List<INode> enrich(
            @Nonnull Optional<String> library, @Nonnull Collection<? extends INode> nodes) {
        return enrich(library, nodes, LIBRARY_ENRICHERS);
    }

    @Nonnull
    List<INode> enrich(
            @Nonnull Optional<String> library,
            @Nonnull Collection<? extends INode> nodes,
            @Nonnull Map<String, List<IEnricher>> libraryEnrichers) {
        return nodes.stream().map(node -> enrichTree(library, node, libraryEnrichers)).toList();
    }

    @Nonnull
    private INode enrichTree(
            @Nonnull Optional<String> inheritedLibrary,
            @Nonnull INode node,
            @Nonnull Map<String, List<IEnricher>> libraryEnrichers) {
        // Use the node's library when the tree combines findings from different libraries.
        final Optional<String> library = node.getLibrary().or(() -> inheritedLibrary);
        final INode enriched = enrichNode(library, node, libraryEnrichers);

        // Traverse collection members with the same library context.
        AbstractAssetCollectionEnricher.enrichMembers(
                enriched, member -> enrichTree(library, member, libraryEnrichers));

        // Reattach ordinary children after enrichment, which may change their kinds.
        final Collection<INode> enrichedChildren = new ArrayList<>();
        final Collection<INode> markForRemoval = new ArrayList<>();
        for (final INode child : enriched.getChildren().values()) {
            final INode enrichedChild = enrichTree(library, child, libraryEnrichers);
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
            @Nonnull Optional<String> library,
            @Nonnull INode node,
            @Nonnull Map<String, List<IEnricher>> libraryEnrichers) {
        // Apply library-specific corrections before deriving shared properties like OIDs.
        for (final IEnricher enricher : library.map(libraryEnrichers::get).orElse(List.of())) {
            node = enricher.enrich(node);
        }

        // Apply shared enrichment for every library.
        for (final IEnricher enricher : SHARED_ENRICHERS) {
            node = enricher.enrich(node);
        }
        // Hints describe this call only. Discard even those no rule recognized before descending.
        node.removeChildOfType(EnrichmentHints.class);
        return node;
    }
}
