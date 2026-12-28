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
package com.ibm.mapper.mapper.ssl;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.mapper.ssl.json.JsonCipherSuite;
import com.ibm.mapper.mapper.ssl.json.JsonCipherSuites;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.Cipher;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.IAlgorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Identifier;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.algorithms.DES;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.RC4;
import com.ibm.mapper.model.algorithms.gost.GOST28147;
import com.ibm.mapper.model.algorithms.gost.GOSTR34122015;
import com.ibm.mapper.model.collections.AssetCollection;
import com.ibm.mapper.model.collections.IdentifierCollection;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class CipherSuiteMapper implements IMapper {

    private static final Map<String, JsonCipherSuite> OPENSSL_SUITES = openSslSuites();

    @Nonnull
    private static Map<String, JsonCipherSuite> openSslSuites() {
        final Map<String, JsonCipherSuite> suites = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        for (JsonCipherSuite suite : JsonCipherSuites.CIPHER_SUITES.values()) {
            suites.put(suite.getIanaName(), suite);
            suite.getOpensslName().ifPresent(name -> suites.put(name, suite));
        }
        return Collections.unmodifiableMap(suites);
    }

    @Nonnull
    @Override
    public Optional<? extends INode> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        Optional<JsonCipherSuite> possibleJsonCipherSuite = findCipherSuite(str);
        if (possibleJsonCipherSuite.isEmpty()) {
            // return a 'simple' cipher object
            return Optional.of(new CipherSuite(str, detectionLocation));
        }
        return Optional.of(toCipherSuite(possibleJsonCipherSuite.get(), detectionLocation));
    }

    /** Match only registered IANA and OpenSSL names, case-insensitively as of OpenSSL 4.0. */
    @Nonnull
    public Optional<CipherSuite> parseOpenSsl(
            @Nullable String name, @Nonnull DetectionLocation location) {
        if (name == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(OPENSSL_SUITES.get(name))
                .map(suite -> toCipherSuite(suite, location));
    }

    enum HashRole {
        RECORD_HMAC,
        DIGEST,
        UNKNOWN
    }

    /** The role of a resolved hash in a TLS suite. */
    @Nonnull
    static HashRole hashRole(@Nonnull JsonCipherSuite suite, @Nullable IAlgorithm encryption) {
        // NULL explicitly disables encryption. An unrecognized cipher has no such meaning.
        if (encryption == null) {
            return suite.getEncAlgorithm().filter("NULL"::equals).isPresent()
                    ? HashRole.RECORD_HMAC
                    : HashRole.UNKNOWN;
        }

        // TLS uses DES in CBC mode, including export variants whose nodes omit the mode.
        final Mode mode =
                encryption instanceof Cipher cipher ? cipher.getMode().orElse(null) : null;
        if (mode instanceof CBC
                || encryption instanceof RC4
                || (mode == null && encryption instanceof DES)) {
            return HashRole.RECORD_HMAC;
        }

        // AEAD and GOST suites (including IMIT and OMAC) keep the digest separate.
        if (mode instanceof GCM
                || mode instanceof CCM
                || encryption.is(AuthenticatedEncryption.class)
                || encryption instanceof GOST28147
                || encryption instanceof GOSTR34122015) {
            return HashRole.DIGEST;
        }
        return HashRole.UNKNOWN;
    }

    @Nonnull
    static CipherSuite toCipherSuite(
            @Nonnull JsonCipherSuite jsonCipherSuite,
            @Nonnull DetectionLocation detectionLocation) {
        List<INode> assets = new ArrayList<>();
        // key agreement
        jsonCipherSuite
                .getKexAlgorithm()
                .flatMap(algoStr -> {
                    final KeyExchangeAlgorithmMapper keyExchangeAlgorithmMapper =
                            new KeyExchangeAlgorithmMapper();
                    return keyExchangeAlgorithmMapper.parse(algoStr, detectionLocation);
                })
                .ifPresent(assets::add);

        // Keep the resolved cipher for the TLS record protection decision below.
        final Optional<? extends IAlgorithm> encryption =
                jsonCipherSuite
                        .getEncAlgorithm()
                        .flatMap(name ->
                                new EncryptionAlgorithmMapper().parse(name, detectionLocation));
        encryption.ifPresent(assets::add);

        // The handshake signature hash is negotiated independently of the suite's hash.
        jsonCipherSuite
                .getAuthAlgorithm()
                .flatMap(name -> new AuthenticationAlgorithmMapper().parse(name, detectionLocation))
                .ifPresent(assets::add);

        // Keep the digest itself when the suite does not establish a record HMAC.
        final HashRole role = hashRole(jsonCipherSuite, encryption.orElse(null));
        jsonCipherSuite
                .getHashAlgorithm()
                .flatMap(name -> new HashAlgorithmMapper().parse(name, detectionLocation))
                .ifPresent(
                        hash -> assets.add(role == HashRole.RECORD_HMAC ? new HMAC(hash) : hash));

        final CipherSuite cipherSuite =
                new CipherSuite(
                        jsonCipherSuite.getIanaName(),
                        new AssetCollection(assets),
                        detectionLocation);
        jsonCipherSuite
                .getIdentifiers()
                .flatMap(ids -> {
                    final List<Identifier> identifiers =
                            Arrays.stream(ids)
                                    .map(idStr -> new Identifier(idStr, detectionLocation))
                                    .toList();
                    return Optional.of(identifiers.stream());
                })
                .map(identifierStream -> new IdentifierCollection(identifierStream.toList()))
                .ifPresent(cipherSuite::put);

        return cipherSuite;
    }

    /**
     * The prefix JSSE keeps for the suites it inherited from SSLv3.
     *
     * <p>Java names those with {@code SSL_} where IANA names them {@code TLS_}, and the rest of the
     * name is identical: {@code SSL_RSA_WITH_NULL_SHA} is {@code TLS_RSA_WITH_NULL_SHA}. The
     * spelling matters because it is the one that appears in source -- dcm4che declares its three
     * {@code Connection} constants with it, and the two its own tools pass as literals are the null
     * cipher and 3DES, which are exactly the suites an inventory is read for.
     */
    private static final String JSSE_LEGACY_PREFIX = "SSL_";

    private static final String IANA_PREFIX = "TLS_";

    @Nonnull
    private static Optional<JsonCipherSuite> findByJsseLegacyName(@Nonnull String identifier) {
        if (!identifier.startsWith(JSSE_LEGACY_PREFIX)) {
            return Optional.empty();
        }
        return Optional.ofNullable(
                JsonCipherSuites.CIPHER_SUITES.get(
                        IANA_PREFIX + identifier.substring(JSSE_LEGACY_PREFIX.length())));
    }

    @Nonnull
    public static Optional<JsonCipherSuite> findCipherSuite(@Nonnull final String identifier) {
        return Optional.ofNullable(JsonCipherSuites.CIPHER_SUITES.get(identifier))
                .or(() -> findByJsseLegacyName(identifier))
                .or(() -> {
                    Collection<JsonCipherSuite> suites = JsonCipherSuites.CIPHER_SUITES.values();
                    for (JsonCipherSuite suite : suites) {
                        if (suite.getGnutlsName().isPresent()
                                && suite.getGnutlsName().get().equals(identifier)) {
                            return Optional.of(suite);
                        }
                        if (suite.getOpensslName().isPresent()
                                && suite.getOpensslName().get().equals(identifier)) {
                            return Optional.of(suite);
                        }
                    }
                    return Optional.empty();
                });
    }
}
