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

import com.ibm.mapper.mapper.jca.JcaAlgorithmMapper;
import com.ibm.mapper.mapper.jca.JcaCurveMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class OpenPgpPublicKeyMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("keys.pgp", 1);
    private final OpenPgpPublicKeyMapper mapper = new OpenPgpPublicKeyMapper();

    @Test
    void distinguishesSigningAndAgreementOnTheSameCurve() {
        Algorithm ec = new JcaCurveMapper().parse("1.2.840.10045.3.1.7", LOCATION).orElseThrow();
        Algorithm signing = mapper.resolve(19, ec);
        Algorithm agreement = mapper.resolve(18, ec);

        assertThat(signing).isInstanceOf(ECDSA.class);
        assertThat(signing.getKind()).isEqualTo(Signature.class);
        assertThat(agreement).isInstanceOf(ECDH.class);
        assertThat(agreement.getKind()).isEqualTo(KeyAgreement.class);
        for (Algorithm algorithm : List.of(signing, agreement)) {
            assertThat(algorithm.getDetectionContext()).isEqualTo(LOCATION);
            assertThat(algorithm.hasChildOfType(EllipticCurve.class))
                    .contains(new Secp256r1(LOCATION));
        }
        assertThat(ec.asString()).isEqualTo("EC-secp256r1");
    }

    @ParameterizedTest
    @CsvSource({"19, ECDSA", "18, ECDH"})
    void keepsTheSuppliedSizeWithoutGuessingACurve(int id, String name) {
        Algorithm ec = (Algorithm) new JcaAlgorithmMapper().parse("EC", LOCATION).orElseThrow();
        ec.put(new KeyLength(256, LOCATION));
        Algorithm resolved = mapper.resolve(id, ec);

        assertThat(resolved.asString()).isEqualTo(name);
        assertThat(resolved.hasChildOfType(KeyLength.class)).contains(new KeyLength(256, LOCATION));
        assertThat(resolved.hasChildOfType(EllipticCurve.class)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
        "18, X25519",
        "25, X25519",
        "22, Ed25519",
        "27, Ed25519",
        "1, RSA",
        "17, DSA",
        "16, ElGamal"
    })
    void preservesSpecificPublicKeyAlgorithms(int id, String name) {
        Algorithm decoded =
                (Algorithm) new JcaAlgorithmMapper().parse(name, LOCATION).orElseThrow();
        assertThat(mapper.resolve(id, decoded)).isSameAs(decoded);
    }

    @Test
    void unknownPacketIdLeavesTheCurveGeneric() {
        Algorithm ec = new JcaCurveMapper().parse("secp384r1", LOCATION).orElseThrow();
        assertThat(mapper.resolve(100, ec)).isSameAs(ec);
    }
}
