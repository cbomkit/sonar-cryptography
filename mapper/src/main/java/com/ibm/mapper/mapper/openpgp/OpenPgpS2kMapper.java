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

import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.model.algorithms.MD5;
import com.ibm.mapper.model.algorithms.OpenPgpS2k;
import com.ibm.mapper.model.algorithms.RIPEMD;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Maps the explicit S2K specifier of an OpenPGP secret key (RFC 9580, Sections 3.7 and 9.5). */
public final class OpenPgpS2kMapper {
    static final int USAGE_AEAD = 253;
    static final int USAGE_CFB = 254;
    static final int USAGE_MALLEABLE_CFB = 255;
    private static final int TYPE_ARGON2 = 4;

    /**
     * Decoded fields only. Types 0, 1 and 3 use the hash ID; type 3 also uses the expanded octet
     * count. Type 4 uses only the passes, parallelism and base-2 memory exponent. Unused fields are
     * ignored.
     */
    public record Specifier(
            int type,
            int hashId,
            long octetCount,
            int passes,
            int parallelism,
            int memoryExponent) {
        /** Fields of a digest-based specifier. Only type 3 has an octet count. */
        public Specifier(int type, int hashId, long octetCount) {
            this(type, hashId, octetCount, 0, 0, 0);
        }

        @Nonnull
        public static Specifier argon2(int passes, int parallelism, int memoryExponent) {
            return new Specifier(TYPE_ARGON2, 0, 0, passes, parallelism, memoryExponent);
        }
    }

    /** Usage 0 means unprotected, whereas specifier type 0 denotes Simple S2K. */
    @Nonnull
    public Optional<PasswordBasedKeyDerivationFunction> parse(
            int s2kUsage, @Nullable Specifier s2k, @Nonnull DetectionLocation location) {
        if (s2k == null
                || (s2kUsage != USAGE_AEAD
                        && s2kUsage != USAGE_CFB
                        && s2kUsage != USAGE_MALLEABLE_CFB)) {
            return Optional.empty();
        }
        if (s2k.type() == TYPE_ARGON2) {
            // Argon2 is only valid for AEAD-protected secret keys (RFC 9580, Section 3.7.2.1).
            return s2kUsage == USAGE_AEAD ? argon2(s2k, location) : Optional.empty();
        }

        final MessageDigest digest =
                switch (s2k.hashId()) {
                    case 1 -> new MD5(location);
                    case 2 -> new SHA(location);
                    case 3 -> new RIPEMD(160, location);
                    case 8 -> new SHA2(256, location);
                    case 9 -> new SHA2(384, location);
                    case 10 -> new SHA2(512, location);
                    case 11 -> new SHA2(224, location);
                    case 12 -> new SHA3(256, location);
                    case 14 -> new SHA3(512, location);
                    default -> null;
                };
        if (digest == null) {
            return Optional.empty();
        }
        return switch (s2k.type()) {
            case 0 -> Optional.of(OpenPgpS2k.simple(digest));
            case 1 -> Optional.of(OpenPgpS2k.salted(digest));
            // RFC 9580, Section 3.7.1.3: the encoded byte expands to 16 << 6 through 31 << 21.
            case 3 ->
                    s2k.octetCount() >= 1024 && s2k.octetCount() <= 65_011_712
                            ? Optional.of(OpenPgpS2k.iteratedAndSalted(digest, s2k.octetCount()))
                            : Optional.empty();
            default -> Optional.empty();
        };
    }

    @Nonnull
    private static Optional<PasswordBasedKeyDerivationFunction> argon2(
            @Nonnull Specifier s2k, @Nonnull DetectionLocation location) {
        if (s2k.passes() < 1
                || s2k.passes() > 255
                || s2k.parallelism() < 1
                || s2k.parallelism() > 255
                || s2k.memoryExponent() < 3
                || s2k.memoryExponent() > 31) {
            return Optional.empty();
        }
        // RFC 9580, Section 3.7.1.4: at least 8 KiB per lane, up to 2^31 KiB.
        final long memoryKiB = 1L << s2k.memoryExponent();
        if (memoryKiB < 8L * s2k.parallelism()) {
            return Optional.empty();
        }
        final Argon2.Cost cost = new Argon2.Cost(memoryKiB, s2k.passes(), s2k.parallelism());
        return Optional.of(new Argon2("id", cost, location));
    }
}
