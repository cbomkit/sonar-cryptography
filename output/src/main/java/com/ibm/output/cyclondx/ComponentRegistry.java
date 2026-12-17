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
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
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
import org.cyclonedx.model.component.crypto.enums.AssetType;

/** The components and dependency edges retained for one report. */
final class ComponentRegistry {
    // Scope names by asset type. A configuration file has no crypto type and can be named
    // after an algorithm without becoming the same component.
    private record Id(@Nullable AssetType type, @Nonnull String value) {}

    @Nonnull private final Map<Id, Component> components = new LinkedHashMap<>();
    @Nonnull private final Map<String, Dependency> dependencies = new LinkedHashMap<>();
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

    /** A key is identified by its reference, which can be shared across detections. */
    @Nonnull
    Component registerKey(
            @Nullable String parentRef,
            @Nonnull Key source,
            @Nonnull Component incoming,
            @Nonnull String keyRef) {
        return register(
                new Id(AssetType.RELATED_CRYPTO_MATERIAL, keyRef), parentRef, source, incoming);
    }

    /** Every occurrence and edge belongs to the first component registered under this identity. */
    @Nonnull
    private Component register(
            @Nonnull Id id,
            @Nullable String parentRef,
            @Nonnull ILocatedNode source,
            @Nonnull Component incoming) {
        if (source instanceof IAsset asset) {
            for (AssetProperty property : propertiesOf(asset)) {
                incoming.addProperty(new Property(property.name(), property.value()));
            }
        }
        final Component kept = components.merge(id, incoming, ComponentMerger::merge);
        libraryRanges.observe(kept.getBomRef(), source.getDetectionContext());
        if (parentRef != null) {
            addDependency(parentRef, kept.getBomRef());
        }
        return kept;
    }

    @Nonnull
    private static Set<AssetProperty> propertiesOf(@Nonnull IAsset asset) {
        // Cipher suites are represented on the protocol component, even for standalone suites.
        if (asset instanceof Protocol
                && asset.getChildren().get(CipherSuiteCollection.class)
                        instanceof CipherSuiteCollection suites) {
            final Set<AssetProperty> properties = new LinkedHashSet<>(asset.getProperties());
            suites.getCollection().forEach(suite -> properties.addAll(suite.getProperties()));
            return properties;
        }
        return asset.getProperties();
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
        for (String certificateRef : issuers.keySet()) {
            issuerRefs(certificateRef).forEach(issuer -> addDependency(certificateRef, issuer));
        }
        components
                .values()
                .forEach(component -> libraryRanges.writeTo(component.getBomRef(), component));
        bom.setComponents(new ArrayList<>(components.values()));
        bom.setDependencies(new ArrayList<>(dependencies.values()));
    }
}
