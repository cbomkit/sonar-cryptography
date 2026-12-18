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
package com.ibm.mapper.mapper.openpgp;

import static com.ibm.mapper.mapper.openpgp.OpenPgpS2kMapper.USAGE_AEAD;
import static com.ibm.mapper.mapper.openpgp.OpenPgpS2kMapper.USAGE_CFB;
import static com.ibm.mapper.mapper.openpgp.OpenPgpS2kMapper.USAGE_MALLEABLE_CFB;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Blowfish;
import com.ibm.mapper.model.algorithms.Camellia;
import com.ibm.mapper.model.algorithms.IDEA;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.algorithms.Twofish;
import com.ibm.mapper.model.algorithms.cast.CAST128;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.EAX;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.OCB;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps the cipher protecting an OpenPGP secret key or subkey (RFC 9580, Sections 3.7.2.1, 9.3 and
 * 9.6). Use {@link #parseProtection} to include a separately specified passphrase KDF.
 */
public final class OpenPgpCipherMapper {
    private static final OpenPgpS2kMapper S2K = new OpenPgpS2kMapper();

    /** An absent or unsupported S2K specifier leaves the known cipher on the key. */
    @Nonnull
    public Optional<SecuredBy> parseProtection(
            int s2kUsage,
            int cipherId,
            int aeadId,
            @Nullable OpenPgpS2kMapper.Specifier s2k,
            @Nonnull DetectionLocation location) {
        return parse(s2kUsage, cipherId, aeadId, location)
                .map(cipher ->
                        S2K.parse(s2kUsage, s2k, location)
                                .map(kdf -> SecuredBy.withKdf(cipher, kdf))
                                .orElseGet(() -> new SecuredBy(cipher)));
    }

    /**
     * Takes the decoded S2K usage octet, symmetric cipher ID and AEAD ID. Pass zero for an absent
     * AEAD ID. Unprotected keys and unknown or inconsistent identifiers give no result.
     */
    @Nonnull
    public Optional<Algorithm> parse(
            int s2kUsage, int cipherId, int aeadId, @Nonnull DetectionLocation location) {
        if (s2kUsage == USAGE_AEAD) {
            // All three OpenPGP AEAD modes require 16-octet blocks (RFC 9580, Sections 5.13.3–5).
            return switch (aeadId) {
                case 1 -> cipherWith128BitBlocks(cipherId, new EAX(location));
                case 2 -> cipherWith128BitBlocks(cipherId, new OCB(location));
                case 3 -> cipherWith128BitBlocks(cipherId, new GCM(location));
                default -> Optional.empty();
            };
        }

        // In LegacyCFB the usage octet itself names the cipher.
        final boolean legacyCfb = s2kUsage != 0 && s2kUsage == cipherId;
        if (aeadId != 0
                || (s2kUsage != USAGE_CFB && s2kUsage != USAGE_MALLEABLE_CFB && !legacyCfb)) {
            return Optional.empty();
        }
        final CFB mode = new CFB(location);
        return switch (cipherId) {
            case 1 -> {
                final IDEA idea = new IDEA(mode, location);
                idea.put(new KeyLength(128, location));
                yield Optional.of(idea);
            }
            case 2 -> Optional.of(new TripleDES(168, mode, location));
            case 3 -> Optional.of(new CAST128(128, mode, location));
            case 4 -> Optional.of(new Blowfish(128, mode, location));
            default -> cipherWith128BitBlocks(cipherId, mode);
        };
    }

    @Nonnull
    private static Optional<Algorithm> cipherWith128BitBlocks(int cipherId, @Nonnull Mode mode) {
        final DetectionLocation location = mode.getDetectionContext();
        return switch (cipherId) {
            case 7 -> Optional.of(new AES(128, mode, location));
            case 8 -> Optional.of(new AES(192, mode, location));
            case 9 -> Optional.of(new AES(256, mode, location));
            case 10 -> Optional.of(new Twofish(256, mode, location));
            case 11 -> Optional.of(new Camellia(128, mode, location));
            case 12 -> Optional.of(new Camellia(192, mode, location));
            case 13 -> Optional.of(new Camellia(256, mode, location));
            default -> Optional.empty();
        };
    }
}
