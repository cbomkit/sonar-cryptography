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
package com.ibm.output.cyclondx;

import com.ibm.mapper.model.AssetProperty;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.material.AbstractCryptographyMaterial;
import com.ibm.output.cyclondx.builder.CertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.RelatedCryptoMaterialComponentBuilder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;

/**
 * The components and edges of one report. Occurrences of the same asset merge into the first
 * component registered under its {@link ComponentId}. That component keeps its bom-ref, and every
 * edge to or from the asset uses it.
 *
 * <p>A report has two kinds of edges, both written as dependencies:
 *
 * <ul>
 *   <li>A <em>dependency</em> from a parent to a child, such as a key to its algorithm. The child
 *       is registered with its parent, so its bom-ref is known when the edge is added.
 *   <li>A typed <em>reference</em>, such as a signature to its signer. The caller adds the target
 *       separately, earlier, later or never, so the registry stores the target's id and resolves it
 *       when the report is written. CycloneDX 1.7 also lists it by its {@link ReferenceType}.
 * </ul>
 */
final class ComponentRegistry {
    /**
     * How the registry finds a component. Most components are found by asset type and name, so a
     * configuration file named after an algorithm stays a separate component. A key is found by its
     * UUID, because distinct keys can share a name.
     */
    private record ComponentId(@Nullable AssetType type, @Nonnull String name) {
        @Nonnull
        static ComponentId of(@Nonnull Component component) {
            final CryptoProperties crypto = component.getCryptoProperties();
            return new ComponentId(
                    crypto == null ? null : crypto.getAssetType(), component.getName());
        }

        @Nonnull
        static ComponentId ofKey(@Nonnull String uuid) {
            return new ComponentId(AssetType.RELATED_CRYPTO_MATERIAL, uuid);
        }

        /** The id the target's component is registered under, derived without traversing it. */
        @Nonnull
        static ComponentId of(@Nonnull IAsset target) {
            return switch (target) {
                case Certificate certificate ->
                        new ComponentId(
                                AssetType.CERTIFICATE,
                                CertificateComponentBuilder.nameOf(certificate));
                case AbstractCryptographyMaterial material ->
                        new ComponentId(
                                AssetType.RELATED_CRYPTO_MATERIAL,
                                RelatedCryptoMaterialComponentBuilder.nameOf(material));
                case Key key -> ofKey(key.getUuid().toString());
                default ->
                        throw new IllegalArgumentException(
                                "Unsupported reference target: " + target.getKind());
            };
        }
    }

    /** A typed reference whose target is resolved when the report is written. */
    private record Reference(@Nonnull ReferenceType type, @Nonnull ComponentId target) {}

    /** A reference resolved to the bom-ref of the component its target merged into. */
    record ResolvedReference(@Nonnull ReferenceType type, @Nonnull String targetRef) {}

    // Components in registration order, and the key UUIDs merged into another key's component.
    @Nonnull private final Map<ComponentId, Component> components = new LinkedHashMap<>();
    @Nonnull private final Map<ComponentId, Component> mergedKeys = new HashMap<>();
    @Nonnull private final ComponentMerger merger = new ComponentMerger();

    // Edges by the bom-ref of their source, each in order of first appearance.
    @Nonnull private final Map<String, Set<String>> dependencies = new LinkedHashMap<>();
    @Nonnull private final Map<String, Set<Reference>> references = new LinkedHashMap<>();

    // Facts collected from every occurrence of a component and written once.
    @Nonnull private final LibraryRangeProperties libraryRanges = new LibraryRangeProperties();
    @Nonnull private final Map<String, Set<String>> namedGroups = new HashMap<>();

    /** Registers an occurrence under its asset type and name. */
    @Nonnull
    Component register(
            @Nullable String parentRef, @Nonnull ILocatedNode source, @Nonnull Component incoming) {
        return register(ComponentId.of(incoming), parentRef, source, incoming);
    }

    /**
     * Registers a key occurrence under {@code keyRef}: its own UUID or, for a fresh subject key on
     * a repeated certificate, the bom-ref of that certificate's first key.
     */
    @Nonnull
    Component registerKey(
            @Nullable String parentRef,
            @Nonnull Key source,
            @Nonnull Component incoming,
            @Nonnull String keyRef) {
        final Component kept = register(ComponentId.ofKey(keyRef), parentRef, source, incoming);

        // A key merged into another keeps its own UUID in the model. Resolve references to it to
        // the kept component, unless that UUID was already found, so links never change target.
        final ComponentId own = ComponentId.ofKey(incoming.getBomRef());
        if (!keyRef.equals(incoming.getBomRef()) && find(own) == null) {
            mergedKeys.put(own, kept);
        }
        return kept;
    }

    @Nonnull
    private Component register(
            @Nonnull ComponentId id,
            @Nullable String parentRef,
            @Nonnull ILocatedNode source,
            @Nonnull Component incoming) {
        // Put the caller's properties on this occurrence, so merging unions them.
        if (source instanceof IAsset asset) {
            for (AssetProperty property : asset.getProperties()) {
                incoming.addProperty(new Property(property.name(), property.value()));
            }
        }

        // Merge into the first component registered under this id.
        final Component kept =
                components.merge(
                        id,
                        incoming,
                        source instanceof AbstractCryptographyMaterial
                                ? merger::mergeMaterial
                                : merger::merge);

        // Attribute the occurrence's library and parent edge to the kept component.
        libraryRanges.observe(kept.getBomRef(), source.getDetectionContext());
        if (parentRef != null) {
            addDependency(parentRef, kept.getBomRef());
        }
        return kept;
    }

    private void addDependency(@Nonnull String parentRef, @Nonnull String childRef) {
        dependencies.computeIfAbsent(parentRef, ref -> new LinkedHashSet<>()).add(childRef);
    }

    /**
     * Records a typed reference from a registered component. Only the target's id is kept, so the
     * target graph is never traversed and the target may be registered later or never.
     */
    void addReference(
            @Nonnull Component source, @Nonnull ReferenceType type, @Nonnull IAsset target) {
        references
                .computeIfAbsent(source.getBomRef(), ref -> new LinkedHashSet<>())
                .add(new Reference(type, ComponentId.of(target)));
    }

    /** Records a TLS named group configured with the protocol component. */
    void addNamedGroup(@Nonnull Component protocol, @Nonnull String group) {
        namedGroups.computeIfAbsent(protocol.getBomRef(), ref -> new LinkedHashSet<>()).add(group);
    }

    /**
     * The bom-ref kept for an asset type and name, or {@code proposedRef} if none is registered
     * yet. An algorithm can be built before the protocol or material that contains it.
     */
    @Nonnull
    String bomRefFor(@Nonnull AssetType type, @Nonnull String name, @Nonnull String proposedRef) {
        final Component kept = find(new ComponentId(type, name));
        return kept == null ? proposedRef : kept.getBomRef();
    }

    /** The bom-refs the component depends on so far, in order of first appearance. */
    @Nonnull
    List<String> dependenciesOf(@Nonnull Component component) {
        return List.copyOf(dependencies.getOrDefault(component.getBomRef(), Set.of()));
    }

    /**
     * The references from a component whose targets are registered, without duplicates. Resolve
     * them on every read, because a later occurrence can supply a target.
     */
    @Nonnull
    List<ResolvedReference> resolvedReferences(@Nonnull String sourceRef) {
        final Set<ResolvedReference> resolved = new LinkedHashSet<>();
        for (Reference reference : references.getOrDefault(sourceRef, Set.of())) {
            final Component target = find(reference.target());
            if (target != null) {
                resolved.add(new ResolvedReference(reference.type(), target.getBomRef()));
            }
        }
        return List.copyOf(resolved);
    }

    /** The named groups configured with the protocol component, in order of first detection. */
    @Nonnull
    List<String> namedGroups(@Nonnull Component protocol) {
        return List.copyOf(namedGroups.getOrDefault(protocol.getBomRef(), Set.of()));
    }

    /** Writes the components and edges. Each read writes the references resolved by then. */
    void writeTo(@Nonnull Bom bom) {
        // Record each resolved reference as a dependency. A resolved reference never changes its
        // target, so the edges recorded by an earlier read stay valid.
        for (String sourceRef : references.keySet()) {
            for (ResolvedReference reference : resolvedReferences(sourceRef)) {
                addDependency(sourceRef, reference.targetRef());
            }
        }

        // Write the library ranges collected from every occurrence of each component.
        components
                .values()
                .forEach(component -> libraryRanges.writeTo(component.getBomRef(), component));

        // Build the CycloneDX objects once per read instead of deduplicating them on each add.
        final List<Dependency> edges = new ArrayList<>(dependencies.size());
        dependencies.forEach((parentRef, childRefs) -> {
            final Dependency parent = new Dependency(parentRef);
            parent.setDependencies(
                    childRefs.stream().map(Dependency::new).collect(Collectors.toList()));
            edges.add(parent);
        });
        bom.setComponents(new ArrayList<>(components.values()));
        bom.setDependencies(edges);
    }

    /** The component an id resolves to. A merged key resolves to the key it merged into. */
    @Nullable private Component find(@Nonnull ComponentId id) {
        final Component merged = mergedKeys.get(id);
        return merged == null ? components.get(id) : merged;
    }
}
