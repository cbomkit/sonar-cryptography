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

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.mapper.openpgp.OpenPgpS2kMapper.Specifier;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class OpenPgpS2kMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("keys/secret.pgp");
    private final OpenPgpS2kMapper mapper = new OpenPgpS2kMapper();

    @ParameterizedTest
    @CsvSource({
        "1, MD5",
        "2, SHA-1",
        "3, RIPEMD-160",
        "8, SHA-256",
        "9, SHA-384",
        "10, SHA-512",
        "11, SHA-224",
        "12, SHA3-256",
        "14, SHA3-512"
    })
    void distinguishesSimpleAndSaltedS2kWithTheSameDigest(int hashId, String digest) {
        PasswordBasedKeyDerivationFunction simple =
                mapper.parse(254, new Specifier(0, hashId, 0), LOCATION).orElseThrow();
        PasswordBasedKeyDerivationFunction salted =
                mapper.parse(255, new Specifier(1, hashId, 0), LOCATION).orElseThrow();
        assertThat(simple.asString()).isEqualTo("OpenPGP-S2K-Simple-" + digest);
        assertThat(salted.asString()).isEqualTo("OpenPGP-S2K-Salted-" + digest);
        for (PasswordBasedKeyDerivationFunction kdf : List.of(simple, salted)) {
            assertThat(kdf.hasChildOfType(MessageDigest.class).map(INode::asString))
                    .contains(digest);
            assertThat(kdf.hasChildOfType(ParameterSetIdentifier.class)).isEmpty();
            assertThat(kdf.getIterations()).isEmpty();
        }
    }

    @Test
    void keepsTheDecodedOctetCountSeparateFromIterations() {
        Specifier specifier = new Specifier(3, 8, 65_536);
        PasswordBasedKeyDerivationFunction kdf =
                mapper.parse(254, specifier, LOCATION).orElseThrow();
        assertThat(kdf.asString()).isEqualTo("OpenPGP-S2K-Iterated-Salted-SHA-256-65536-octets");
        assertThat(kdf.hasChildOfType(MessageDigest.class).map(INode::asString))
                .contains("SHA-256");
        assertThat(kdf.hasChildOfType(ParameterSetIdentifier.class).map(INode::asString))
                .contains("65536-octets");
        assertThat(kdf.getIterations()).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "3, 4, 16, 65536",
        "4, 4, 16, 65536",
        "3, 3, 16, 65536",
        "1, 1, 3, 8",
        "255, 255, 31, 2147483648"
    })
    void preservesArgon2idAndAllThreeCosts(
            int passes, int parallelism, int exponent, long memoryKiB) {
        Specifier specifier = new Specifier(4, 0, 0, passes, parallelism, exponent);
        Argon2 kdf = (Argon2) mapper.parse(253, specifier, LOCATION).orElseThrow();
        assertThat(kdf.hasChildOfType(ParameterSetIdentifier.class).map(INode::asString))
                .contains("id");
        assertThat(kdf.getCost()).contains(new Argon2.Cost(memoryKiB, passes, parallelism));
        assertThat(kdf.asString())
                .isEqualTo("Argon2id-" + memoryKiB + "-" + passes + "-" + parallelism);
        assertThat(kdf.hasChildOfType(MessageDigest.class)).isEmpty();
        assertThat(mapper.parse(254, specifier, LOCATION)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "0, 4, 16",
        "256, 4, 16",
        "3, 0, 16",
        "3, 256, 16",
        "3, 3, 4",
        "3, 4, -1",
        "3, 4, 32"
    })
    void rejectsInvalidArgon2Costs(int passes, int parallelism, int exponent) {
        Specifier specifier = new Specifier(4, 0, 0, passes, parallelism, exponent);
        assertThat(mapper.parse(253, specifier, LOCATION)).isEmpty();
    }

    @Test
    void onlyExplicitlyProtectedKeysHaveAnS2kSpecifier() {
        Specifier simple = new Specifier(0, 8, 0);
        assertThat(mapper.parse(0, simple, LOCATION)).isEmpty();
        assertThat(mapper.parse(7, simple, LOCATION)).isEmpty();
        assertThat(mapper.parse(254, null, LOCATION)).isEmpty();
        assertThat(new OpenPgpCipherMapper().parseProtection(0, 7, 0, simple, LOCATION)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"2, 8, 0", "101, 8, 0", "1, 13, 0", "3, 8, 0", "3, 8, 96", "3, 8, 65011713"})
    void keepsTheKnownCipherWhenTheSpecifierIsUnsupported(int type, int hashId, long count) {
        Specifier specifier = new Specifier(type, hashId, count);
        SecuredBy protection =
                new OpenPgpCipherMapper()
                        .parseProtection(254, 7, 0, specifier, LOCATION)
                        .orElseThrow();
        assertThat(protection.getAlgorithm().map(INode::asString)).contains("AES-128-CFB");
        assertThat(protection.getKdf()).isEmpty();
    }
}
