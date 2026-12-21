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
package com.ibm.mapper.model.material;

import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import javax.annotation.Nonnull;

/**
 * A time-stamp token. It has no algorithm of its own: link it to its message imprint and to the
 * signature over it, whose digest is distinct from the imprint. Targets are not traversed or
 * verified.
 */
public final class TokenMaterial extends AbstractCryptographyMaterial {
    @Nonnull private final List<DigestMaterial> messageImprints;
    @Nonnull private final List<SignatureMaterial> signatures;

    private TokenMaterial(@Nonnull Builder builder) {
        super(builder);
        this.messageImprints = new ArrayList<>();
        this.signatures = new ArrayList<>();
    }

    private TokenMaterial(@Nonnull TokenMaterial source) {
        super(source);
        this.messageImprints = new ArrayList<>(source.messageImprints);
        this.signatures = new ArrayList<>(source.signatures);
    }

    @Nonnull
    public static Builder builder(@Nonnull DetectionLocation location) {
        return new Builder(location);
    }

    /** Records the digest of the time-stamped data. */
    public void addMessageImprint(@Nonnull DigestMaterial digest) {
        messageImprints.add(Objects.requireNonNull(digest, "digest"));
    }

    /** Records the signature of the time-stamp authority over this token. */
    public void addSignature(@Nonnull SignatureMaterial signature) {
        signatures.add(Objects.requireNonNull(signature, "signature"));
    }

    @Nonnull
    public List<DigestMaterial> getMessageImprints() {
        return Collections.unmodifiableList(messageImprints);
    }

    @Nonnull
    public List<SignatureMaterial> getSignatures() {
        return Collections.unmodifiableList(signatures);
    }

    @Nonnull
    @Override
    public TokenMaterial deepCopy() {
        return new TokenMaterial(this);
    }

    public static final class Builder
            extends AbstractCryptographyMaterialBuilder<TokenMaterial, Builder> {
        private Builder(@Nonnull DetectionLocation location) {
            super(location, null);
        }

        @Nonnull
        @Override
        TokenMaterial create() {
            return new TokenMaterial(this);
        }

        @Nonnull
        @Override
        Builder self() {
            return this;
        }
    }
}
