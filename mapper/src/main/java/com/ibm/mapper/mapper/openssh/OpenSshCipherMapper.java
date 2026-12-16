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
package com.ibm.mapper.mapper.openssh;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps the case-sensitive cipher names listed by {@code ssh -Q cipher}. An OpenSSH private key
 * names its KDF separately; pair it with the returned cipher using {@code SecuredBy.withKdf}.
 */
public final class OpenSshCipherMapper implements IMapper {
    private static final OpenSslCipherMapper CIPHERS = new OpenSslCipherMapper();
    private static final Map<String, String> OPENSSL_NAMES =
            Map.of(
                    "3des-cbc", "DES-EDE3-CBC",
                    "aes128-cbc", "AES-128-CBC",
                    "aes192-cbc", "AES-192-CBC",
                    "aes256-cbc", "AES-256-CBC",
                    "aes128-ctr", "AES-128-CTR",
                    "aes192-ctr", "AES-192-CTR",
                    "aes256-ctr", "AES-256-CTR",
                    "aes128-gcm@openssh.com", "AES-128-GCM",
                    "aes256-gcm@openssh.com", "AES-256-GCM",
                    "chacha20-poly1305@openssh.com", "ChaCha20-Poly1305");

    @Override
    @Nonnull
    public Optional<Algorithm> parse(@Nullable String name, @Nonnull DetectionLocation location) {
        if (name == null) {
            return Optional.empty();
        }
        return CIPHERS.parse(OPENSSL_NAMES.get(name), location).map(Algorithm.class::cast);
    }
}
