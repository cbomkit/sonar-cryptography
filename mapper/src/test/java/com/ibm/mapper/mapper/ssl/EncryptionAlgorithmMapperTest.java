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

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.mapper.ssl.EncryptionAlgorithmMapper.Encryption;
import com.ibm.mapper.mapper.ssl.EncryptionAlgorithmMapper.HashRole;
import com.ibm.mapper.mapper.ssl.json.JsonCipherSuite;
import com.ibm.mapper.mapper.ssl.json.JsonCipherSuites;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.Test;

public class EncryptionAlgorithmMapperTest {

    @Test
    public void everyCatalogEntryHasAnExplicitHashRole() {
        final DetectionLocation location = new DetectionLocation("Example.java");

        // Report the affected suite when a catalog refresh adds an unfamiliar label.
        for (JsonCipherSuite suite : JsonCipherSuites.CIPHER_SUITES.values()) {
            String label = suite.getEncAlgorithm().orElse(null);
            Encryption encryption = EncryptionAlgorithmMapper.forSuite(label, location);
            assertThat(encryption.hashRole())
                    .as("%s: %s", suite.getIanaName(), label)
                    .isNotEqualTo(HashRole.UNKNOWN);
            if ("NULL".equals(label)) {
                assertThat(encryption.algorithm()).as(suite.getIanaName()).isEmpty();
            } else {
                assertThat(encryption.algorithm()).as(suite.getIanaName()).isPresent();
            }
        }
    }

    @Test
    public void unknownLabelsPreserveTheDigestWithoutInferringHmac() {
        final DetectionLocation location = new DetectionLocation("Example.java");
        final SHA2 digest = new SHA2(256, location);

        // Neither a partial label match nor missing metadata establishes a record HMAC.
        for (String label : new String[] {"UNKNOWN CBC", "RC4 UNKNOWN", "", null}) {
            Encryption encryption = EncryptionAlgorithmMapper.forSuite(label, location);
            assertThat(encryption.hashRole()).as("label: %s", label).isEqualTo(HashRole.UNKNOWN);
            assertThat(encryption.algorithm()).isEmpty();
            assertThat(encryption.mapHash(digest)).isSameAs(digest);
        }
    }
}
