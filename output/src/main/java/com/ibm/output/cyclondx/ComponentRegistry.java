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
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.PublicKey;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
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

/** The components and dependency edges retained for one report. */
final class ComponentRegistry {
    // Scope names by asset type. A configuration file has no crypto type and can be named
    // after an algorithm without becoming the same component.
    private record Id(@Nullable AssetType type, @Nonnull String value) {}

    @Nonnull private final Map<Id, Component> components = new LinkedHashMap<>();
    @Nonnull private final ComponentMerger merger = new ComponentMerger();
    @Nonnull private final Map<String, Dependency> dependencies = new LinkedHashMap<>();
    @Nonnull private final Map<String, String> publicKeyRefsByName = new HashMap<>();
    @Nonnull private final Map<String, String> keyAliases = new HashMap<>();
    @Nonnull private final Map<String, Set<Id>> issuers = new LinkedHashMap<>();
    @Nonnull private final LibraryRangeProperties libraryRanges = new LibraryRangeProperties();
    @Nonnull private final Map<String, Set<String>> namedGroups = new HashMap<>();

    @Nonnull
    Component register(
            @Nullable String parentRef, @Nonnull ILocatedNode source, @Nonnull Component incoming) {
        final CryptoProperties crypto = incoming.getCryptoProperties();
        final Id id = new Id(crypto == null ? null : crypto.getAssetType(), incoming.getName());
        return register(id, parentRef, source, incoming);
    }

    /** A supplied identity groups public keys across certificates and standalone detections. */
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
        return register(
                new Id(AssetType.RELATED_CRYPTO_MATERIAL, keyRef), parentRef, source, incoming);
    }

    /** A partial certificate may have established the subject's UUID before its identity. */
    private void identifySubjectKey(@Nonnull String previousRef, @Nonnull String name) {
        // Never join two different supplied identities through a certificate.
        final Id id = new Id(AssetType.RELATED_CRYPTO_MATERIAL, previousRef);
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
        final Component kept = components.get(new Id(AssetType.RELATED_CRYPTO_MATERIAL, known));
        merger.merge(kept, previous);
        components.remove(id);
        libraryRanges.merge(known, previousRef);
        keyAliases.put(previousRef, known);
    }

    @Nonnull
    private String resolveKeyRef(@Nonnull String ref) {
        return keyAliases.getOrDefault(ref, ref);
    }

    /** The algorithm reference is known only after the key's children have been registered. */
    void observeKeyAlgorithm(@Nonnull Component key, @Nonnull String ref) {
        final RelatedCryptoMaterialProperties material =
                key.getCryptoProperties().getRelatedCryptoMaterialProperties();
        if (material.getType() == RelatedCryptoMaterialType.PUBLIC_KEY) {
            material.setAlgorithmRef(
                    merger.mergeFact(
                            key.getBomRef(), "algorithmRef", material.getAlgorithmRef(), ref));
        } else {
            material.setAlgorithmRef(ref);
        }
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
        final Component kept = components.merge(id, incoming, merger::merge);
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

    /** Collect issuer identities across all occurrences of the issued certificate. */
    void observeIssuer(@Nonnull Component certificate, @Nonnull String issuerComponentName) {
        issuers.computeIfAbsent(certificate.getBomRef(), ref -> new LinkedHashSet<>())
                .add(new Id(AssetType.CERTIFICATE, issuerComponentName));
    }

    /**
     * Resolve on each read: a later add may supply the issuer under a different occurrence UUID.
     */
    @Nonnull
    List<String> issuerRefs(@Nonnull String certificateRef) {
        return issuers.getOrDefault(certificateRef, Set.of()).stream()
                .map(components::get)
                .filter(Objects::nonNull)
                .map(Component::getBomRef)
                .toList();
    }

    /** Cipher-suite algorithms are built before their enclosing protocol is registered. */
    @Nonnull
    String protocolRef(@Nonnull String name, @Nonnull String proposedRef) {
        final Component kept = components.get(new Id(AssetType.PROTOCOL, name));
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
        // Resolve late key identities before writing the graph and the version-specific links.
        if (!keyAliases.isEmpty()) {
            resolveKeyAliases();
        }

        // Issuers can arrive after the certificates that reference them.
        for (String certificateRef : issuers.keySet()) {
            issuerRefs(certificateRef).forEach(issuer -> addDependency(certificateRef, issuer));
        }
        components
                .values()
                .forEach(component -> libraryRanges.writeTo(component.getBomRef(), component));
        bom.setComponents(new ArrayList<>(components.values()));
        bom.setDependencies(new ArrayList<>(dependencies.values()));
    }

    private void resolveKeyAliases() {
        // Move outgoing edges of retired keys to the retained keys.
        keyAliases.forEach((previous, kept) -> {
            final Dependency parent = dependencies.remove(previous);
            if (parent != null) {
                parent.getDependencies().forEach(child -> addDependency(kept, child.getRef()));
            }
        });

        // Redirect incoming edges, deduplicating parents that already reference the retained key.
        for (Dependency parent : dependencies.values()) {
            final List<Dependency> children = parent.getDependencies();
            if (children.stream().anyMatch(child -> keyAliases.containsKey(child.getRef()))) {
                parent.setDependencies(new ArrayList<>());
                children.forEach(child ->
                        parent.addDependency(new Dependency(resolveKeyRef(child.getRef()))));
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
                    protocol.setCryptoRefArray(dependencyRefs(component));
                }
            }
        }
    }
}
