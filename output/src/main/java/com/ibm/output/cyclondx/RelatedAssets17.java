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

/** Resolve typed 1.7 links only after merging has established the retained BOM references. */
final class RelatedAssets17 {
    @Nonnull private final Map<String, String> types;
    @Nonnull private final List<ComponentRegistry.Link> references;
    @Nonnull private final List<RelatedCryptographicAsset> links = new ArrayList<>();

    private RelatedAssets17(
            @Nonnull Map<String, String> types, @Nonnull List<ComponentRegistry.Link> references) {
        this.types = types;
        this.references = references;
    }

    /**
     * Rebuild links on every read: later occurrences can add targets or change their references.
     */
    static void resolve(@Nonnull List<Component> components, @Nonnull ComponentRegistry registry) {
        final Map<String, String> types = new HashMap<>();
        for (Component component : components) {
            final CryptoProperties crypto = component.getCryptoProperties();
            if (crypto != null && crypto.getAssetType() != null) {
                types.put(component.getBomRef(), linkType(crypto));
            }
        }
        for (Component component : components) {
            final CryptoProperties crypto = component.getCryptoProperties();
            if (crypto == null
                    || crypto.getAssetType() == null
                    || crypto.getAssetType() == AssetType.ALGORITHM) {
                continue;
            }
            final RelatedAssets17 links =
                    new RelatedAssets17(types, registry.links(component.getBomRef()));
            switch (crypto.getAssetType()) {
                case CERTIFICATE ->
                        CertificateComponentBuilder17.finish(
                                crypto.getCertificateProperties(), links);
                case RELATED_CRYPTO_MATERIAL ->
                        RelatedCryptoMaterialComponentBuilder17.finish(
                                crypto.getRelatedCryptoMaterialProperties(), links);
                case PROTOCOL ->
                        ProtocolComponentBuilder17.finish(
                                crypto.getProtocolProperties(),
                                links,
                                registry.namedGroups(component));
            }
        }
    }

    /** Use the asset type, or the key type for keys, in camel case as in the 1.7 examples. */
    @Nonnull
    private static String linkType(@Nonnull CryptoProperties crypto) {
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

    void add(@Nullable String ref) {
        final String type = ref == null ? null : types.get(ref);
        if (type != null) {
            add(type, ref);
        }
    }

    private void add(@Nonnull String type, @Nonnull String ref) {
        final RelatedCryptographicAsset asset = new RelatedCryptographicAsset();
        asset.setType(type);
        asset.setRef(ref);
        links.add(asset);
    }

    @Nullable List<RelatedCryptographicAsset> build() {
        references.forEach(link -> add(link.role(), link.ref()));
        return links.isEmpty() ? null : links;
    }
}
