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
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * A signature found in a file, with an optional {@link Signature} algorithm. Its signers, digests
 * and time-stamp tokens are references in the order the caller added them. Targets are not
 * traversed or verified.
 */
public final class SignatureMaterial extends AbstractCryptographyMaterial {
    // Two keys can be equal yet differ in UUID, so lists keep both rather than dropping one.
    @Nonnull private final List<IAsset> signers;
    @Nonnull private final List<DigestMaterial> digests;
    @Nonnull private final List<TokenMaterial> timestamps;

    private SignatureMaterial(@Nonnull Builder builder) {
        super(builder);
        this.signers = new ArrayList<>();
        this.digests = new ArrayList<>();
        this.timestamps = new ArrayList<>();
    }

    private SignatureMaterial(@Nonnull SignatureMaterial source) {
        super(source);
        this.signers = new ArrayList<>(source.signers);
        this.digests = new ArrayList<>(source.digests);
        this.timestamps = new ArrayList<>(source.timestamps);
    }

    @Nonnull
    public static Builder builder(@Nonnull DetectionLocation location) {
        return new Builder(location);
    }

    /** Records that the caller matched the signer identifier to this certificate. */
    public void addSigner(@Nonnull Certificate certificate) {
        signers.add(Objects.requireNonNull(certificate, "certificate"));
    }

    /** Records that the caller matched the signer identifier to this key. */
    public void addSigner(@Nonnull Key key) {
        signers.add(Objects.requireNonNull(key, "key"));
    }

    /** Records the digest this signature covers. */
    public void addDigest(@Nonnull DigestMaterial digest) {
        digests.add(Objects.requireNonNull(digest, "digest"));
    }

    /** Records a time-stamp token attached to this signature. */
    public void addTimestamp(@Nonnull TokenMaterial token) {
        timestamps.add(Objects.requireNonNull(token, "token"));
    }

    /** The certificates and keys added as signers. Each is a {@link Certificate} or {@link Key}. */
    @Nonnull
    public List<IAsset> getSigners() {
        return Collections.unmodifiableList(signers);
    }

    @Nonnull
    public List<DigestMaterial> getDigests() {
        return Collections.unmodifiableList(digests);
    }

    @Nonnull
    public List<TokenMaterial> getTimestamps() {
        return Collections.unmodifiableList(timestamps);
    }

    @Nonnull
    @Override
    public SignatureMaterial deepCopy() {
        return new SignatureMaterial(this);
    }

    public static final class Builder
            extends AbstractCryptographyMaterialBuilder<SignatureMaterial, Builder> {
        private Builder(@Nonnull DetectionLocation location) {
            super(location, Signature.class);
        }

        /**
         * The signature algorithm. Its kind must be {@link Signature} or a subtype, such as the
         * {@code ProbabilisticSignatureScheme} of RSA-PSS. Create RSA as {@code new
         * RSA(Signature.class, location)}, because its default kind is public-key encryption.
         *
         * @throws IllegalArgumentException if the algorithm is not a signature
         */
        @Nonnull
        public Builder algorithm(@Nullable Algorithm algorithm) {
            return withAlgorithm(algorithm);
        }

        @Nonnull
        @Override
        SignatureMaterial create() {
            return new SignatureMaterial(this);
        }

        @Nonnull
        @Override
        Builder self() {
            return this;
        }
    }
}
