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

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PublicKey;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.RelatedCryptoMaterialProperties17;
import com.ibm.output.cyclondx.builder.IRelatedCryptoMaterialComponentBuilder;
import com.ibm.output.cyclondx.builder.RelatedCryptoMaterialComponentBuilder;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.evidence.Occurrence;

/** Adds the public-key fingerprint missing from Core 13.5.0 (#771) and the 1.7 algorithm link. */
final class RelatedCryptoMaterialComponentBuilder17
        implements IRelatedCryptoMaterialComponentBuilder {
    @Nonnull
    private final RelatedCryptoMaterialProperties17 properties =
            new RelatedCryptoMaterialProperties17();

    @Nonnull
    private IRelatedCryptoMaterialComponentBuilder delegate =
            RelatedCryptoMaterialComponentBuilder.create(properties);

    @Nonnull
    @Override
    public IRelatedCryptoMaterialComponentBuilder name(@Nullable INode node) {
        delegate = delegate.name(node);
        return this;
    }

    @Nonnull
    @Override
    public IRelatedCryptoMaterialComponentBuilder type(@Nullable INode node) {
        delegate = delegate.type(node);
        return this;
    }

    @Nonnull
    @Override
    public IRelatedCryptoMaterialComponentBuilder size(@Nullable INode node) {
        delegate = delegate.size(node);
        return this;
    }

    @Nonnull
    @Override
    public IRelatedCryptoMaterialComponentBuilder keyMetadata(@Nullable INode node) {
        delegate = delegate.keyMetadata(node);
        properties.fingerprint =
                node instanceof PublicKey key
                        ? key.getFingerprint().map(CryptoProperties17MixIn::hash).orElse(null)
                        : null;
        return this;
    }

    @Nonnull
    @Override
    public IRelatedCryptoMaterialComponentBuilder occurrences(@Nullable Occurrence... occurrences) {
        delegate = delegate.occurrences(occurrences);
        return this;
    }

    @Nonnull
    @Override
    public Component build() {
        return delegate.build();
    }

    static void finish(
            @Nonnull RelatedCryptoMaterialProperties material, @Nonnull RelatedAssets17 assets) {
        // securedBy.algorithmRef describes the protecting algorithm and remains a separate field.
        assets.add(material.getAlgorithmRef());
        material.setRelatedCryptographicAssets(assets.build());
    }
}
