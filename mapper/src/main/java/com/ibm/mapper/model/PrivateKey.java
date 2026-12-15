/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package com.ibm.mapper.model;

import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class PrivateKey extends Key {
    public PrivateKey(@Nonnull PublicKeyEncryption publicKeyEncryption) {
        super(publicKeyEncryption, PrivateKey.class);
    }

    public PrivateKey(@Nonnull Signature signature) {
        super(signature, PrivateKey.class);
    }

    public PrivateKey(@Nonnull KeyAgreement keyAgreement) {
        super(keyAgreement, PrivateKey.class);
    }

    public PrivateKey(@Nonnull Key key) {
        super(key, key.detectionLocation, PrivateKey.class);
    }

    public PrivateKey(@Nonnull DetectionLocation detectionLocation, @Nullable String keyFormat) {
        this(detectionLocation, keyFormat, null);
    }

    public PrivateKey(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String keyFormat,
            @Nullable IAlgorithm algorithm) {
        this(detectionLocation, keyFormat, algorithm, null);
    }

    /**
     * A private key whose envelope, such as a PKCS#8 {@code EncryptedPrivateKeyInfo}, is protected
     * by {@code securedBy}. The protecting algorithm is never taken as the key's own algorithm.
     */
    public PrivateKey(
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String keyFormat,
            @Nullable IAlgorithm algorithm,
            @Nullable SecuredBy securedBy) {
        super(detectionLocation, keyFormat, algorithm, securedBy, PrivateKey.class);
    }
}
