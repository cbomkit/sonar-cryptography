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
package com.ibm.mapper.mapper.openssl;

import com.ibm.mapper.mapper.ssl.CipherSuiteMapper;
import com.ibm.mapper.mapper.ssl.NamedGroupMapper;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps values from OpenSSL TLS settings and their corresponding API calls. Lists retain explicit
 * names in input order, including repeats. Selectors and operators are not evaluated.
 */
public final class OpenSslTlsMapper {
    private static final Pattern CIPHER_SEPARATORS = Pattern.compile("[:,\\s]+");
    private static final Pattern GROUP_SEPARATORS = Pattern.compile("[:,/\\s]+");
    private final CipherSuiteMapper suiteMapper = new CipherSuiteMapper();
    private final NamedGroupMapper groupMapper = new NamedGroupMapper();

    /** {@code CipherString} or {@code SSL[_CTX]_set_cipher_list} states no single version. */
    @Nonnull
    public Optional<TLS> cipherString(@Nullable String value, @Nonnull DetectionLocation location) {
        return withSuites(new TLS(location), value);
    }

    /** {@code Ciphersuites} or {@code SSL[_CTX]_set_ciphersuites} configures TLS 1.3. */
    @Nonnull
    public Optional<TLS> cipherSuites(@Nullable String value, @Nonnull DetectionLocation location) {
        return withSuites(new TLS(new Version("1.3", location)), value);
    }

    @Nonnull
    private Optional<TLS> withSuites(@Nonnull TLS tls, @Nullable String value) {
        final List<CipherSuite> suites =
                tokens(value, CIPHER_SEPARATORS)
                        .map(name -> suiteMapper.parseOpenSsl(name, tls.getDetectionContext()))
                        .flatMap(Optional::stream)
                        .toList();
        if (suites.isEmpty()) {
            return Optional.empty();
        }
        tls.put(new CipherSuiteCollection(suites));
        return Optional.of(tls);
    }

    /**
     * A complete TLS version in {@code MinProtocol} or {@code MaxProtocol}; {@code None} is
     * unbounded.
     */
    @Nonnull
    public Optional<TLS> protocolBound(
            @Nullable String value, @Nonnull DetectionLocation location) {
        if (value == null) {
            return Optional.empty();
        }
        final String version =
                switch (value.strip()) {
                    case "TLSv1" -> "1.0";
                    case "TLSv1.1" -> "1.1";
                    case "TLSv1.2" -> "1.2";
                    case "TLSv1.3" -> "1.3";
                    default -> null;
                };
        return Optional.ofNullable(version).map(v -> new TLS(new Version(v, location)));
    }

    /**
     * Each recognized {@code Groups} or {@code Curves} entry is one choice, even for a hybrid.
     * Flatten OpenSSL 3.5 tuples in source order; key-share and optional markers don't change the
     * algorithms a group names.
     */
    @Nonnull
    public List<NamedGroup> groups(@Nullable String value, @Nonnull DetectionLocation location) {
        return tokens(value, GROUP_SEPARATORS)
                .map(OpenSslTlsMapper::groupName)
                .map(name -> groupMapper.parseOpenSsl(name, location))
                .flatMap(Optional::stream)
                .toList();
    }

    @Nonnull
    private static String groupName(@Nonnull String token) {
        if (token.startsWith("*?") || token.startsWith("?*")) {
            return token.substring(2);
        }
        return token.startsWith("*") || token.startsWith("?") ? token.substring(1) : token;
    }

    @Nonnull
    private static Stream<String> tokens(@Nullable String value, @Nonnull Pattern separators) {
        return value == null
                ? Stream.empty()
                : separators.splitAsStream(value).filter(token -> !token.isEmpty());
    }
}
