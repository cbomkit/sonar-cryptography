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
import javax.annotation.Nonnull;

/**
 * A time-stamp token. It has no algorithm of its own: link it to its message imprint and to the
 * signature over it, whose digest is distinct from the imprint.
 */
public final class TokenMaterial extends AbstractCryptographyMaterial {
    private TokenMaterial(@Nonnull Builder builder) {
        super(builder);
    }

    private TokenMaterial(@Nonnull TokenMaterial source) {
        super(source);
    }

    @Nonnull
    public static Builder builder(@Nonnull DetectionLocation location) {
        return new Builder(location);
    }

    public void addMessageImprint(@Nonnull DigestMaterial digest) {
        reference(Role.DIGEST, digest);
    }

    public void addSignature(@Nonnull SignatureMaterial signature) {
        reference(Role.SIGNATURE, signature);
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
