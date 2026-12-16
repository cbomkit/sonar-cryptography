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
package com.ibm.mapper.mapper.jca;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.algorithms.X448;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class JcaKeyAgreementMapperTest {

    @ParameterizedTest
    @ValueSource(strings = {"DH", "DiffieHellman"})
    void recognizesFiniteFieldAgreementNames(String name) {
        final KeyAgreement agreement =
                new JcaKeyAgreementMapper()
                        .parse(name, new DetectionLocation("key.der"))
                        .orElseThrow();
        assertThat(agreement.getKind()).isEqualTo(KeyAgreement.class);
        assertThat(agreement.asString()).isEqualTo("FFDH");
    }

    @ParameterizedTest
    @CsvSource({"FFDH, 1.2.840.113549.1.3.1", "FFDH, 1.2.840.10046.2.1", "ECDH, 1.3.132.1.12"})
    void preservesTheSuppliedAgreementOid(String name, String oid) {
        final DetectionLocation location = new DetectionLocation("key.der");
        for (String alias : List.of(oid, "OID." + oid)) {
            final KeyAgreement agreement =
                    new JcaKeyAgreementMapper().parse(alias, location).orElseThrow();
            assertThat(agreement.getKind()).isEqualTo(KeyAgreement.class);
            assertThat(agreement.asString()).isEqualTo(name);
            assertThat(agreement.hasChildOfType(Oid.class)).map(INode::asString).contains(oid);
        }
    }

    @Test
    void base() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

        JcaKeyAgreementMapper jcaKeyAgreementMapperTest = new JcaKeyAgreementMapper();
        Optional<KeyAgreement> keyAgreementOptional =
                jcaKeyAgreementMapperTest.parse("X448", testDetectionLocation);

        assertThat(keyAgreementOptional).isPresent();
        assertThat(keyAgreementOptional.get()).isInstanceOf(X448.class);
        assertThat(keyAgreementOptional.get().is(KeyAgreement.class)).isTrue();
    }
}
