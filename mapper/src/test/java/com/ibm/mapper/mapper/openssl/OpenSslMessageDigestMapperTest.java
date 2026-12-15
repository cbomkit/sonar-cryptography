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

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.ExtendableOutputFunction;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class OpenSslMessageDigestMapperTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "openssl");

    private final OpenSslMessageDigestMapper mapper = new OpenSslMessageDigestMapper();

    @ParameterizedTest
    @CsvSource({
        "MD2, MD2",
        "MD4, MD4",
        "MD5, MD5",
        "SSL3-MD5, MD5",
        "SHA1, SHA-1",
        "SHA-1, SHA-1",
        "SSL3-SHA1, SHA-1",
        "SHA2-224, SHA-224",
        "SHA-224, SHA-224",
        "SHA224, SHA-224",
        "SHA2-256, SHA-256",
        "SHA-256, SHA-256",
        "SHA256, SHA-256",
        "SHA2-384, SHA-384",
        "SHA-384, SHA-384",
        "SHA384, SHA-384",
        "SHA2-512, SHA-512",
        "SHA-512, SHA-512",
        "SHA512, SHA-512",
        "SHA2-512/224, SHA-512/224",
        "SHA-512/224, SHA-512/224",
        "SHA512-224, SHA-512/224",
        "SHA2-512/256, SHA-512/256",
        "SHA-512/256, SHA-512/256",
        "SHA512-256, SHA-512/256",
        "SHA3-224, SHA3-224",
        "SHA3-256, SHA3-256",
        "SHA3-384, SHA3-384",
        "SHA3-512, SHA3-512",
        "BLAKE2S-256, BLAKE2s-256",
        "BLAKE2s256, BLAKE2s-256",
        "BLAKE2B-512, BLAKE2b-512",
        "BLAKE2b512, BLAKE2b-512",
        "RIPEMD-160, RIPEMD-160",
        "RIPEMD160, RIPEMD-160",
        "RIPEMD, RIPEMD-160",
        "RMD160, RIPEMD-160",
        "SM3, SM3",
        "WHIRLPOOL, Whirlpool"
    })
    void mapsTheNamesOfTheOpenSslProviders(String name, String digest) {
        final Optional<MessageDigest> mapped = mapper.parse(name, LOCATION);

        assertThat(mapped).isPresent();
        assertThat(mapped.get().asString()).isEqualTo(digest);
        assertThat(mapped.get().is(MessageDigest.class)).isTrue();
    }

    @ParameterizedTest
    @CsvSource({
        "SHAKE-128, SHAKE128",
        "SHAKE128, SHAKE128",
        "SHAKE-256, SHAKE256",
        "SHAKE256, SHAKE256"
    })
    void mapsShakeAsAnExtendableOutputFunction(String name, String digest) {
        final Optional<MessageDigest> mapped = mapper.parse(name, LOCATION);

        assertThat(mapped).isPresent();
        assertThat(mapped.get().asString()).isEqualTo(digest);
        assertThat(mapped.get().is(ExtendableOutputFunction.class)).isTrue();
    }

    @Test
    void comparesNamesWithoutCase() {
        final Optional<MessageDigest> mapped = mapper.parse("sha2-256", LOCATION);

        assertThat(mapped).isPresent();
        assertThat(mapped.get().asString()).isEqualTo("SHA-256");
        assertThat(mapped.get().getDigestSize()).map(DigestSize::getValue).contains(256);
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "MD5-SHA1",
                "MDC2",
                "KECCAK-256",
                "SHA2-256/192",
                "2.16.840.1.101.3.4.2.1",
                "SHA",
                " SHA256",
                ""
            })
    void doesNotMapOtherNames(String name) {
        assertThat(mapper.parse(name, LOCATION)).isEmpty();
    }

    @Test
    void doesNotMapAMissingName() {
        assertThat(mapper.parse(null, LOCATION)).isEmpty();
    }
}
