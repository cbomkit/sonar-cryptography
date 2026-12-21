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

import com.ibm.mapper.model.material.AbstractCryptographyMaterial.Role;
import javax.annotation.Nonnull;

/**
 * What a typed reference states about its target. Each type is written as a dependency in both
 * versions, and in 1.7 also as a {@code relatedCryptographicAssets} entry with this name.
 */
enum ReferenceType {
    /** A certificate to the certificate the caller identified as its issuer. */
    ISSUER("issuer"),
    /** A signature to the certificate or key the caller matched to its signer. */
    SIGNER("signer"),
    /** A signature to the digest it covers, or a time-stamp token to its message imprint. */
    DIGEST("digest"),
    /** A signature to its time-stamp token. */
    TIMESTAMP("timestamp"),
    /** A time-stamp token to its own signature. */
    SIGNATURE("signature");

    @Nonnull private final String name17;

    ReferenceType(@Nonnull String name17) {
        this.name17 = name17;
    }

    /** The {@code relatedCryptographicAssets} type in CycloneDX 1.7. */
    @Nonnull
    String name17() {
        return name17;
    }

    @Nonnull
    static ReferenceType of(@Nonnull Role role) {
        return switch (role) {
            case SIGNER -> SIGNER;
            case DIGEST -> DIGEST;
            case TIMESTAMP -> TIMESTAMP;
            case SIGNATURE -> SIGNATURE;
        };
    }
}
