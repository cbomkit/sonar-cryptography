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

import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/** A signature found in a file, with an optional {@link Signature} algorithm. */
public final class SignatureMaterial extends AbstractCryptographyMaterial {
    private SignatureMaterial(@Nonnull Builder<SignatureMaterial> builder) {
        super(builder, Signature.class);
    }

    private SignatureMaterial(@Nonnull SignatureMaterial source) {
        super(source);
    }

    @Nonnull
    public static Builder<SignatureMaterial> builder(@Nonnull DetectionLocation location) {
        return new Builder<>(location, SignatureMaterial::new);
    }

    public void addSigner(@Nonnull Certificate certificate) {
        reference("signer", certificate);
    }

    public void addSigner(@Nonnull Key key) {
        reference("signer", key);
    }

    public void addDigest(@Nonnull DigestMaterial digest) {
        reference("digest", digest);
    }

    public void addTimestamp(@Nonnull TokenMaterial token) {
        reference("timestamp", token);
    }

    @Nonnull
    @Override
    public SignatureMaterial deepCopy() {
        return new SignatureMaterial(this);
    }
}
