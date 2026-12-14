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
package com.ibm.mapper.mapper.jca;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.HKDF;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class JcaKDFMapperTest {
    private final JcaKDFMapper mapper = new JcaKDFMapper();
    private final DetectionLocation location =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

    @ParameterizedTest
    @CsvSource({
        "HKDF-SHA256, 1.2.840.113549.1.9.16.3.28, SHA-256",
        "hkdf-sha384, 1.2.840.113549.1.9.16.3.29, SHA-384",
        "HKDF-SHA512, 1.2.840.113549.1.9.16.3.30, SHA-512"
    })
    void resolvesDigestFromStandardNamesAndProviderAliases(String name, String oid, String digest) {
        for (String alias : List.of(name, oid, "OID." + oid)) {
            final HKDF hkdf = mapper.parse(alias, location).orElseThrow();
            assertThat(hkdf.asString()).isEqualTo("HKDF-" + digest);
            assertThat(hkdf.hasChildOfType(MessageDigest.class))
                    .map(INode::asString)
                    .contains(digest);
        }
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"HKDF", "HKDF-SHA224", "SHA-256", "AES", "1.2.840.113549.1.9.16.3.31"})
    void doesNotGuessADigest(String name) {
        assertThat(mapper.parse(name, location)).isEmpty();
    }
}
