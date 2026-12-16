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

import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class OpenPgpCipherMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("keys/secret.pgp");
    private final OpenPgpCipherMapper mapper = new OpenPgpCipherMapper();

    @ParameterizedTest
    @CsvSource({
        "254, 7, 0, AES-128-CFB",
        "253, 9, 2, AES-256-OCB",
        "255, 2, 0, DES-EDE3-CFB",
        "1, 1, 0, IDEA-CFB"
    })
    void mapsTheSameCipherAndParametersAsOpenSsl(
            int usage, int cipherId, int aeadId, String openSslName) {
        Algorithm cipher = mapper.parse(usage, cipherId, aeadId, LOCATION).orElseThrow();
        INode expected = new OpenSslCipherMapper().parse(openSslName, LOCATION).orElseThrow();
        assertThat(cipher).usingRecursiveComparison().isEqualTo(expected);
    }

    @ParameterizedTest
    @CsvSource({
        "1, IDEA-CFB, 128",
        "2, 3DES-168-CFB, 168",
        "3, CAST5-128-CFB, 128",
        "4, Blowfish-128-CFB, 128"
    })
    void mapsCiphersWith64BitBlocksOnlyInCfb(int cipherId, String name, int bits) {
        Algorithm cipher = mapper.parse(254, cipherId, 0, LOCATION).orElseThrow();
        assertThat(cipher.asString()).isEqualTo(name);
        assertThat(cipher.hasChildOfType(KeyLength.class)).contains(new KeyLength(bits, LOCATION));
        for (int aeadId : new int[] {1, 2, 3}) {
            assertThat(mapper.parse(253, cipherId, aeadId, LOCATION)).isEmpty();
        }
    }

    @ParameterizedTest
    @CsvSource({
        "7, AES-128",
        "8, AES-192",
        "9, AES-256",
        "10, Twofish-256",
        "11, CAMELLIA-128",
        "12, CAMELLIA-192",
        "13, CAMELLIA-256"
    })
    void mapsCfbAndEachAeadModeForCiphersWith128BitBlocks(int cipherId, String name) {
        assertThat(mapper.parse(254, cipherId, 0, LOCATION).map(INode::asString))
                .contains(name + "-CFB");
        assertThat(mapper.parse(253, cipherId, 1, LOCATION).map(INode::asString))
                .contains(name + "-EAX");
        assertThat(mapper.parse(253, cipherId, 2, LOCATION).map(INode::asString))
                .contains(name + "-OCB");
        assertThat(mapper.parse(253, cipherId, 3, LOCATION).map(INode::asString))
                .contains(name + "-GCM");
    }

    @ParameterizedTest
    @CsvSource({
        "0, 0, 0",
        "0, 7, 0",
        "252, 7, 0",
        "7, 9, 0",
        "7, 7, 1",
        "254, 0, 0",
        "254, 5, 0",
        "254, 6, 0",
        "254, 7, 2",
        "255, 9, 3",
        "253, 0, 1",
        "253, 100, 2",
        "253, 9, 0",
        "253, 9, 4"
    })
    void rejectsUnprotectedKeysAndUnknownOrInconsistentIds(int usage, int cipherId, int aeadId) {
        assertThat(mapper.parse(usage, cipherId, aeadId, LOCATION)).isEmpty();
    }
}
