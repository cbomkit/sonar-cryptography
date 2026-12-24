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
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.material.AbstractCryptographyMaterial;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.padding.PKCS5;
import com.ibm.output.cyclondx.builder.CertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.RelatedCryptoMaterialComponentBuilder;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;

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
 *
 * <p>Several key UUIDs can share one component: a fresh subject key on a repeated certificate, or
 * public keys with the same supplied identity. When a later certificate occurrence supplies the
 * identity that joins two key components, the second is retired. Every UUID resolves to the
 * retained key, and edges to a retired key are redirected when the report is written.
 */
final class ComponentRegistry {
    private sealed interface ComponentId permits AlgorithmId, NamedId {}

    private record AlgorithmId(@Nonnull IAlgorithm algorithm) implements ComponentId {
        private AlgorithmId {
            // The caller can reuse and modify the tree after this occurrence is registered.
            algorithm = (IAlgorithm) algorithm.deepCopy();

            // JCA reports PKCS5 where PEM names just the 3DES key length and CBC mode (#719).
            // Match that exact structure on the lookup copy, keeping the reported padding intact.
            if (algorithm.getName().equals("3DES")
                    && algorithm.getChildren().containsKey(Padding.class)
                    && algorithm.getChildren().get(KeyLength.class) instanceof KeyLength length) {
                final var location = algorithm.getDetectionContext();
                final TripleDES jca =
                        new TripleDES(
                                length.getValue(),
                                new CBC(location),
                                new PKCS5(location),
                                location);
                if (algorithm.hasSameStructureAs(jca)) {
                    algorithm.removeChildOfType(Padding.class);
                }
            }
        }

        @Override
        public boolean equals(Object other) {
            return other instanceof AlgorithmId id && algorithm.hasSameStructureAs(id.algorithm);
        }

        @Override
        public int hashCode() {
            // Variants share a bucket. The mapper compares their defining parameters.
            return Objects.hash(algorithm.getKind(), algorithm.getName());
        }
    }

    /**
     * Non-algorithm components are found by asset type and name. Keys use their UUID because
     * distinct keys can share a name.
     */
    private record NamedId(@Nullable AssetType type, @Nonnull String name) implements ComponentId {
        @Nonnull
        static NamedId of(@Nonnull Component component) {
            final CryptoProperties crypto = component.getCryptoProperties();
            return new NamedId(crypto == null ? null : crypto.getAssetType(), component.getName());
        }

        @Nonnull
        static NamedId ofKey(@Nonnull String uuid) {
            return new NamedId(AssetType.RELATED_CRYPTO_MATERIAL, uuid);
        }

        /** The id the target's component is registered under, derived without traversing it. */
        @Nonnull
        static NamedId of(@Nonnull IAsset target) {
            return switch (target) {
                case Certificate certificate ->
                        new NamedId(
                                AssetType.CERTIFICATE,
                                CertificateComponentBuilder.nameOf(certificate));
                case AbstractCryptographyMaterial material ->
                        new NamedId(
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
    private record Reference(@Nonnull ReferenceType type, @Nonnull NamedId target) {}

    /** A reference resolved to the bom-ref of the component its target merged into. */
    record ResolvedReference(@Nonnull ReferenceType type, @Nonnull String targetRef) {}

    // Components in registration order.
    @Nonnull private final Map<ComponentId, Component> components = new LinkedHashMap<>();
    @Nonnull private final ComponentMerger merger = new ComponentMerger();

    // Keys that share a component, each mapped to the bom-ref of the key that absorbed it: by
    // supplied identity, by the UUID of a key registered into another key's component, and by
    // the bom-ref of a key component retired when a later identity joined it to another.
    @Nonnull private final Map<String, String> publicKeyRefsByName = new HashMap<>();
    @Nonnull private final Map<NamedId, String> mergedKeyRefs = new HashMap<>();
    @Nonnull private final Map<String, String> retiredKeyRefs = new HashMap<>();

    // Edges by the bom-ref of their source, each in order of first appearance.
    @Nonnull private final Map<String, Set<String>> dependencies = new LinkedHashMap<>();
    @Nonnull private final Map<String, Set<Reference>> references = new LinkedHashMap<>();

    // Facts collected from every occurrence of a component and written once.
    @Nonnull private final LibraryRangeProperties libraryRanges = new LibraryRangeProperties();
    @Nonnull private final Map<String, Set<String>> namedGroups = new HashMap<>();

    /** Algorithms with the same display name can have different primitives or parameters. */
    @Nonnull
    Component register(
            @Nullable String parentRef, @Nonnull ILocatedNode source, @Nonnull Component incoming) {
        final ComponentId id =
                source instanceof IAlgorithm algorithm
                        ? new AlgorithmId(algorithm)
                        : NamedId.of(incoming);
        return register(id, parentRef, source, incoming);
    }

    /**
     * Registers a key occurrence. It joins the subject key a repeated certificate already reported
     * under {@code previousRef}, or an earlier public key with the same supplied identity.
     * Otherwise it gets its own component under its UUID.
     */
    @Nonnull
    Component registerKey(
            @Nullable String parentRef,
            @Nonnull Key source,
            @Nonnull Component incoming,
            @Nullable String previousRef) {
        // A repeated certificate can group fresh subject key nodes even without a key identity.
        String keyRef = resolveKeyRef(previousRef == null ? incoming.getBomRef() : previousRef);
        if (source instanceof PublicKey key && key.getIdentity().isPresent()) {
            if (previousRef != null) {
                identifySubjectKey(keyRef, incoming.getName());
            }
            keyRef =
                    publicKeyRefsByName.computeIfAbsent(
                            incoming.getName(), name -> incoming.getBomRef());
        }

        // Register under the retained UUID so a later partial certificate can reuse its reference.
        final Component kept = register(NamedId.ofKey(keyRef), parentRef, source, incoming);

        // References to this key's own UUID resolve to the kept component, unless that UUID was
        // already found on its own, so a link never changes target.
        final NamedId own = NamedId.ofKey(incoming.getBomRef());
        if (!kept.getBomRef().equals(incoming.getBomRef()) && find(own) == null) {
            mergedKeyRefs.put(own, kept.getBomRef());
        }
        return kept;
    }

    /** A partial certificate may have established the subject's UUID before its identity. */
    private void identifySubjectKey(@Nonnull String previousRef, @Nonnull String name) {
        // Never join two different supplied identities through a certificate.
        final NamedId id = NamedId.ofKey(previousRef);
        final Component previous = components.get(id);
        if (publicKeyRefsByName.containsKey(previous.getName())) {
            return;
        }

        // Retain the original reference unless another file already identified this key.
        final String known = publicKeyRefsByName.putIfAbsent(name, previousRef);
        if (known == null) {
            previous.setName(name);
            return;
        }

        // A later certificate occurrence connects two previously separate components.
        final Component kept = components.get(NamedId.ofKey(known));
        merger.merge(kept, previous);
        components.remove(id);
        libraryRanges.merge(known, previousRef);
        retiredKeyRefs.put(previousRef, known);
    }

    @Nonnull
    private String resolveKeyRef(@Nonnull String ref) {
        return retiredKeyRefs.getOrDefault(ref, ref);
    }

    /** The algorithm reference is known only after the key's children have been registered. */
    void mergeKeyAlgorithm(@Nonnull Component key, @Nonnull String algorithmRef) {
        final RelatedCryptoMaterialProperties material =
                key.getCryptoProperties().getRelatedCryptoMaterialProperties();
        if (material.getType() == RelatedCryptoMaterialType.PUBLIC_KEY) {
            material.setAlgorithmRef(
                    merger.mergeFact(
                            key.getBomRef(),
                            "algorithmRef",
                            material.getAlgorithmRef(),
                            algorithmRef));
        } else {
            material.setAlgorithmRef(algorithmRef);
        }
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
                .add(new Reference(type, NamedId.of(target)));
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
        final Component kept = find(new NamedId(type, name));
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
        // Move edges and key fields off keys retired since an earlier read.
        if (!retiredKeyRefs.isEmpty()) {
            redirectRetiredKeys();
        }

        // Record each resolved reference as a dependency. References resolve past retired keys.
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

    private void redirectRetiredKeys() {
        // Move the outgoing edges of retired keys to the retained keys.
        retiredKeyRefs.forEach((retiredRef, retainedRef) -> {
            final Set<String> childRefs = dependencies.remove(retiredRef);
            if (childRefs != null) {
                childRefs.forEach(childRef -> addDependency(retainedRef, childRef));
            }
        });

        // Redirect incoming edges, keeping each child once in order of first appearance.
        for (Map.Entry<String, Set<String>> parent : dependencies.entrySet()) {
            if (parent.getValue().stream().anyMatch(retiredKeyRefs::containsKey)) {
                parent.setValue(
                        parent.getValue().stream()
                                .map(this::resolveKeyRef)
                                .collect(Collectors.toCollection(LinkedHashSet::new)));
            }
        }

        // These are the two component fields that can refer to a public key.
        for (Component component : components.values()) {
            final CryptoProperties crypto = component.getCryptoProperties();
            if (crypto == null) {
                continue;
            }
            if (crypto.getCertificateProperties() != null) {
                final var certificate = crypto.getCertificateProperties();
                final String ref = certificate.getSubjectPublicKeyRef();
                if (ref != null) {
                    certificate.setSubjectPublicKeyRef(resolveKeyRef(ref));
                }
            } else if (crypto.getProtocolProperties() != null) {
                final var protocol = crypto.getProtocolProperties();
                if (protocol.getCryptoRefArray() != null) {
                    protocol.setCryptoRefArray(dependenciesOf(component));
                }
            }
        }
    }

    /**
     * The component an id resolves to. A key UUID registered into another key's component, or a key
     * component retired by a later identity, resolves to the key that absorbed it.
     */
    @Nullable private Component find(@Nonnull NamedId id) {
        final String mergedRef = mergedKeyRefs.get(id);
        final NamedId target = mergedRef == null ? id : NamedId.ofKey(mergedRef);
        final Component component = components.get(target);
        if (component != null || target.type() != AssetType.RELATED_CRYPTO_MATERIAL) {
            return component;
        }
        final String retainedRef = retiredKeyRefs.get(target.name());
        return retainedRef == null ? null : components.get(NamedId.ofKey(retainedRef));
    }
}
