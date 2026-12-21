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

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** A digest, such as a signed content digest or a time-stamp message imprint. */
public final class DigestMaterial extends AbstractCryptographyMaterial {
    private DigestMaterial(@Nonnull Builder builder) {
        super(builder);
    }

    private DigestMaterial(@Nonnull DigestMaterial source) {
        super(source);
    }

    @Nonnull
    public static Builder builder(@Nonnull DetectionLocation location) {
        return new Builder(location);
    }

    @Nonnull
    @Override
    public DigestMaterial deepCopy() {
        return new DigestMaterial(this);
    }

    public static final class Builder
            extends AbstractCryptographyMaterialBuilder<DigestMaterial, Builder> {
        private Builder(@Nonnull DetectionLocation location) {
            super(location, MessageDigest.class);
        }

        /**
         * The digest algorithm. Its kind must be {@link MessageDigest} or a subtype.
         *
         * @throws IllegalArgumentException if the algorithm is not a message digest
         */
        @Nonnull
        public Builder algorithm(@Nullable Algorithm algorithm) {
            return withAlgorithm(algorithm);
        }

        @Nonnull
        @Override
        DigestMaterial create() {
            return new DigestMaterial(this);
        }

        @Nonnull
        @Override
        Builder self() {
            return this;
        }
    }
}
