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
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;

/** The components and dependency edges retained for one report. */
final class ComponentRegistry {
    // Scope names by asset type. A configuration file has no crypto type and can be named
    // after an algorithm without becoming the same component.
    private record Id(@Nullable AssetType type, @Nonnull String value) {}

    private record Reference(@Nonnull String role, @Nonnull Id target) {}

    record Link(@Nonnull String role, @Nonnull String ref) {}

    @Nonnull private final Map<Id, Component> components = new LinkedHashMap<>();
    @Nonnull private final ComponentMerger merger = new ComponentMerger();
    @Nonnull private final Map<String, Dependency> dependencies = new LinkedHashMap<>();
    @Nonnull private final Map<String, Set<Reference>> references = new LinkedHashMap<>();
    @Nonnull private final Map<Id, Component> keyTargets = new HashMap<>();
    @Nonnull private final LibraryRangeProperties libraryRanges = new LibraryRangeProperties();
    @Nonnull private final Map<String, Set<String>> namedGroups = new HashMap<>();

    @Nonnull
    Component register(
            @Nullable String parentRef, @Nonnull ILocatedNode source, @Nonnull Component incoming) {
        final CryptoProperties crypto = incoming.getCryptoProperties();
        final Id id = new Id(crypto == null ? null : crypto.getAssetType(), incoming.getName());
        return register(id, parentRef, source, incoming);
    }

    /** A key is identified by its reference, which can be shared across detections. */
    @Nonnull
    Component registerKey(
            @Nullable String parentRef,
            @Nonnull Key source,
            @Nonnull Component incoming,
            @Nonnull String keyRef) {
        final Component kept =
                register(
                        new Id(AssetType.RELATED_CRYPTO_MATERIAL, keyRef),
                        parentRef,
                        source,
                        incoming);
        // A fresh subject key on a repeated certificate contributes to the first key.
        // Keep that resolution stable even if the caller later adds the key on its own.
        keyTargets.putIfAbsent(
                new Id(AssetType.RELATED_CRYPTO_MATERIAL, incoming.getBomRef()), kept);
        return kept;
    }

    /** Every occurrence and edge belongs to the first component registered under this identity. */
    @Nonnull
    private Component register(
            @Nonnull Id id,
            @Nullable String parentRef,
            @Nonnull ILocatedNode source,
            @Nonnull Component incoming) {
        if (source instanceof IAsset asset) {
            for (AssetProperty property : asset.getProperties()) {
                incoming.addProperty(new Property(property.name(), property.value()));
            }
        }
        final Component kept =
                components.merge(
                        id,
                        incoming,
                        source instanceof AbstractCryptographyMaterial
                                ? merger::mergeMaterial
                                : merger::merge);
        libraryRanges.observe(kept.getBomRef(), source.getDetectionContext());
        if (parentRef != null) {
            addDependency(parentRef, kept.getBomRef());
        }
        return kept;
    }

    private void addDependency(@Nonnull String parentRef, @Nonnull String childRef) {
        dependencies
                .computeIfAbsent(parentRef, Dependency::new)
                .addDependency(new Dependency(childRef));
    }

    /** Retain only the target's lookup identity, so links never traverse the target graph. */
    void observeReference(@Nonnull Component source, @Nonnull String role, @Nonnull IAsset target) {
        final Id id =
                switch (target) {
                    case Certificate certificate ->
                            new Id(
                                    AssetType.CERTIFICATE,
                                    CertificateComponentBuilder.nameOf(certificate));
                    case AbstractCryptographyMaterial material ->
                            new Id(
                                    AssetType.RELATED_CRYPTO_MATERIAL,
                                    RelatedCryptoMaterialComponentBuilder.nameOf(material));
                    case Key key ->
                            new Id(AssetType.RELATED_CRYPTO_MATERIAL, key.getUuid().toString());
                    default ->
                            throw new IllegalArgumentException(
                                    "Unsupported reference target: " + target.getKind());
                };
        references
                .computeIfAbsent(source.getBomRef(), ref -> new LinkedHashSet<>())
                .add(new Reference(role, id));
    }

    /** Resolve on each read: a later add may supply a target under a different occurrence UUID. */
    @Nonnull
    List<Link> links(@Nonnull String sourceRef) {
        final Set<Reference> pending = references.get(sourceRef);
        if (pending == null) {
            return List.of();
        }
        final Set<Link> links = new LinkedHashSet<>();
        for (Reference reference : pending) {
            final Id id = reference.target();
            final Component target = keyTargets.getOrDefault(id, components.get(id));
            if (target != null) {
                links.add(new Link(reference.role(), target.getBomRef()));
            }
        }
        return List.copyOf(links);
    }

    /** Algorithms can be built before their enclosing protocol or material is registered. */
    @Nonnull
    String refFor(@Nonnull AssetType type, @Nonnull String name, @Nonnull String proposedRef) {
        final Component kept = components.get(new Id(type, name));
        return kept == null ? proposedRef : kept.getBomRef();
    }

    @Nonnull
    List<String> dependencyRefs(@Nonnull Component component) {
        final Dependency parent = dependencies.get(component.getBomRef());
        return parent == null
                ? List.of()
                : parent.getDependencies().stream().map(Dependency::getRef).toList();
    }

    /** A TLS named group configured with the protocol component, in order of first detection. */
    void observeNamedGroup(@Nonnull Component protocol, @Nonnull String group) {
        namedGroups.computeIfAbsent(protocol.getBomRef(), ref -> new LinkedHashSet<>()).add(group);
    }

    @Nonnull
    List<String> namedGroups(@Nonnull Component protocol) {
        return List.copyOf(namedGroups.getOrDefault(protocol.getBomRef(), Set.of()));
    }

    void writeTo(@Nonnull Bom bom) {
        for (String sourceRef : references.keySet()) {
            links(sourceRef).forEach(link -> addDependency(sourceRef, link.ref()));
        }
        components
                .values()
                .forEach(component -> libraryRanges.writeTo(component.getBomRef(), component));
        bom.setComponents(new ArrayList<>(components.values()));
        bom.setDependencies(new ArrayList<>(dependencies.values()));
    }
}
