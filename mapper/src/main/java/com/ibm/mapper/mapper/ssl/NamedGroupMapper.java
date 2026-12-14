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
package com.ibm.mapper.mapper.ssl;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.algorithms.DH;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.algorithms.X448;
import com.ibm.mapper.model.curves.Brainpoolp256r1;
import com.ibm.mapper.model.curves.Brainpoolp384r1;
import com.ibm.mapper.model.curves.Brainpoolp512r1;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.curves.Secp521r1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Maps a TLS supported group to the key exchange algorithms that it specifies. */
public final class NamedGroupMapper implements IMapper {

    private static final Map<String, String> OPENSSL_ALIASES =
            Map.of(
                    "P-256", "SECP256R1",
                    "PRIME256V1", "SECP256R1",
                    "P-384", "SECP384R1",
                    "P-521", "SECP521R1");

    @Nonnull
    @Override
    public Optional<NamedGroup> parse(@Nullable String name, @Nonnull DetectionLocation location) {
        return parse(name, location, Map.of());
    }

    /** Resolve OpenSSL curve aliases while keeping the spelling used to name the group. */
    @Nonnull
    public Optional<NamedGroup> parseOpenSsl(
            @Nullable String name, @Nonnull DetectionLocation location) {
        return parse(name, location, OPENSSL_ALIASES);
    }

    @Nonnull
    private static Optional<NamedGroup> parse(
            @Nullable String name,
            @Nonnull DetectionLocation location,
            @Nonnull Map<String, String> aliases) {
        if (name == null) {
            return Optional.empty();
        }

        final NamedGroup group = new NamedGroup(name, location);
        final String key = name.toUpperCase(Locale.ROOT);
        switch (aliases.getOrDefault(key, key)) {
            case "X25519MLKEM768" -> {
                group.put(new X25519(location));
                group.put(new MLKEM(768, location));
            }
            case "SECP256R1MLKEM768" -> {
                group.put(new ECDH(new Secp256r1(location)));
                group.put(new MLKEM(768, location));
            }
            case "SECP384R1MLKEM1024" -> {
                group.put(new ECDH(new Secp384r1(location)));
                group.put(new MLKEM(1024, location));
            }
            case "MLKEM512" -> group.put(new MLKEM(512, location));
            case "MLKEM768" -> group.put(new MLKEM(768, location));
            case "MLKEM1024" -> group.put(new MLKEM(1024, location));
            case "X25519" -> group.put(new X25519(location));
            case "X448" -> group.put(new X448(location));
            case "SECP256R1" -> group.put(new ECDH(new Secp256r1(location)));
            case "SECP384R1" -> group.put(new ECDH(new Secp384r1(location)));
            case "SECP521R1" -> group.put(new ECDH(new Secp521r1(location)));
            case "BRAINPOOLP256R1", "BRAINPOOLP256R1TLS13" ->
                    group.put(new ECDH(new Brainpoolp256r1(location)));
            case "BRAINPOOLP384R1", "BRAINPOOLP384R1TLS13" ->
                    group.put(new ECDH(new Brainpoolp384r1(location)));
            case "BRAINPOOLP512R1", "BRAINPOOLP512R1TLS13" ->
                    group.put(new ECDH(new Brainpoolp512r1(location)));
            case "FFDHE2048", "FFDHE3072", "FFDHE4096", "FFDHE6144", "FFDHE8192" -> {
                final DH dh = new DH(KeyAgreement.class, location);
                dh.put(new KeyLength(Integer.parseInt(name.substring("ffdhe".length())), location));
                group.put(dh);
            }
            default -> {
                return Optional.empty();
            }
        }
        return Optional.of(group);
    }
}
