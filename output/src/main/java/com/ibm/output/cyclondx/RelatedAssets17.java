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

import com.ibm.output.cyclondx.ComponentRegistry.ResolvedReference;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptographicAsset;
import org.cyclonedx.model.component.crypto.enums.AssetType;

/**
 * Builds the 1.7 {@code relatedCryptographicAssets} of one component after merging has fixed the
 * retained bom-refs. An entry comes from one of two sources:
 *
 * <ul>
 *   <li>A field that already holds a bom-ref, such as {@code algorithmRef}. Its entry is typed by
 *       the target component, e.g. {@code algorithm} or {@code publicKey}.
 *   <li>A {@link ResolvedReference} from the registry, typed by its {@link ReferenceType}.
 * </ul>
 */
final class RelatedAssets17 {
    @Nonnull private final Map<String, String> targetTypes;
    @Nonnull private final List<ResolvedReference> references;
    @Nonnull private final List<RelatedCryptographicAsset> fieldEntries = new ArrayList<>();

    RelatedAssets17(
            @Nonnull Map<String, String> targetTypes, @Nonnull List<ResolvedReference> references) {
        this.targetTypes = targetTypes;
        this.references = references;
    }

    /** Rebuild the entries on every read: later occurrences can add targets or references. */
    static void resolve(@Nonnull List<Component> components, @Nonnull ComponentRegistry registry) {
        // Type each component once, so a field's entry can name the kind of its target.
        final Map<String, String> targetTypes = new HashMap<>();
        for (Component component : components) {
            final CryptoProperties crypto = component.getCryptoProperties();
            if (crypto != null && crypto.getAssetType() != null) {
                targetTypes.put(component.getBomRef(), targetType(crypto));
            }
        }

        // Let each asset type add its fields, followed by the component's references.
        for (Component component : components) {
            final CryptoProperties crypto = component.getCryptoProperties();
            if (crypto == null
                    || crypto.getAssetType() == null
                    || crypto.getAssetType() == AssetType.ALGORITHM) {
                continue;
            }
            final RelatedAssets17 assets =
                    new RelatedAssets17(
                            targetTypes, registry.resolvedReferences(component.getBomRef()));
            switch (crypto.getAssetType()) {
                case CERTIFICATE ->
                        CertificateComponentBuilder17.finish(
                                crypto.getCertificateProperties(), assets);
                case RELATED_CRYPTO_MATERIAL ->
                        RelatedCryptoMaterialComponentBuilder17.finish(
                                crypto.getRelatedCryptoMaterialProperties(), assets);
                case PROTOCOL ->
                        ProtocolComponentBuilder17.finish(
                                crypto.getProtocolProperties(),
                                assets,
                                registry.namedGroups(component));
            }
        }
    }

    /** Use the asset type, or the key type for keys, in camel case as in the 1.7 examples. */
    @Nonnull
    private static String targetType(@Nonnull CryptoProperties crypto) {
        final RelatedCryptoMaterialProperties material =
                crypto.getRelatedCryptoMaterialProperties();
        final String name =
                crypto.getAssetType() == AssetType.RELATED_CRYPTO_MATERIAL
                                && material != null
                                && material.getType() != null
                        ? material.getType().getName()
                        : crypto.getAssetType().getName();
        final StringBuilder camel = new StringBuilder(name.length());
        boolean upper = false;
        for (char c : name.toCharArray()) {
            if (c == '-') {
                upper = true;
            } else {
                camel.append(upper ? Character.toUpperCase(c) : c);
                upper = false;
            }
        }
        return camel.toString();
    }

    /** Adds the entry for a field holding a bom-ref, skipping one that is unset or unreported. */
    void add(@Nullable String targetRef) {
        final String type = targetRef == null ? null : targetTypes.get(targetRef);
        if (type != null) {
            fieldEntries.add(entry(type, targetRef));
        }
    }

    /**
     * The field entries in the order added, then the references. Building does not change the
     * state, so a second call returns the same list.
     */
    @Nullable List<RelatedCryptographicAsset> build() {
        final List<RelatedCryptographicAsset> entries = new ArrayList<>(fieldEntries);
        references.forEach(
                reference -> entries.add(entry(reference.type().name17(), reference.targetRef())));
        return entries.isEmpty() ? null : entries;
    }

    @Nonnull
    private static RelatedCryptographicAsset entry(@Nonnull String type, @Nonnull String ref) {
        final RelatedCryptographicAsset entry = new RelatedCryptographicAsset();
        entry.setType(type);
        entry.setRef(ref);
        return entry;
    }
}
