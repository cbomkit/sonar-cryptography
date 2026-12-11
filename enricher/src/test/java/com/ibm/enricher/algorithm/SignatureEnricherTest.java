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
package com.ibm.enricher.algorithm;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.enricher.TestBase;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import org.junit.jupiter.api.Test;

class SignatureEnricherTest extends TestBase {

    @Test
    void shaAndDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "SSL");
        final DSA dsa = new DSA(testDetectionLocation);
        dsa.put(new SHA2(384, testDetectionLocation));
        this.logBefore(dsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(dsa);
        this.logAfter(enriched);

        assertThat(dsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(dsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.3");
    }

    @Test
    void shaAndECDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "SSL");
        final ECDSA ecdsa = new ECDSA(testDetectionLocation);
        ecdsa.put(new SHA3(384, testDetectionLocation));
        this.logBefore(ecdsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(ecdsa);
        this.logAfter(enriched);

        assertThat(ecdsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(ecdsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.11");
    }

    @Test
    void shaAndRSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "SSL");
        final RSA rsa = new RSA(Signature.class, testDetectionLocation);
        rsa.put(new SHA2(224, new SHA2(512, testDetectionLocation), testDetectionLocation));
        this.logBefore(rsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(rsa);
        this.logAfter(enriched);

        assertThat(rsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(rsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("1.2.840.113549.1.1.15");
    }

    @Test
    void shaAndMLDSA() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Bc");
        final MLDSA mldsa = new MLDSA(44, testDetectionLocation);
        mldsa.put(new SHA2(512, testDetectionLocation));
        this.logBefore(mldsa);

        final SignatureEnricher signatureEnricher = new SignatureEnricher();
        final INode enriched = signatureEnricher.enrich(mldsa);
        this.logAfter(enriched);

        assertThat(mldsa.hasChildOfType(Oid.class)).isPresent();
        assertThat(mldsa.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.32");
    }

    @Test
    void slhDsa() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Bc");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final SPHINCSPlus sha2 = new SPHINCSPlus("SHA2-128s", testDetectionLocation);
        signatureEnricher.enrich(sha2);
        assertThat(sha2.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.20");

        final SPHINCSPlus shake = new SPHINCSPlus("SHAKE-256f", testDetectionLocation);
        signatureEnricher.enrich(shake);
        assertThat(shake.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.31");
    }

    @Test
    void hashSlhDsa() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Bc");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final SPHINCSPlus sha2 = new SPHINCSPlus("SHA2-128f", testDetectionLocation);
        sha2.put(new SHA2(256, testDetectionLocation));
        signatureEnricher.enrich(sha2);
        assertThat(sha2.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.36");

        final SPHINCSPlus shake = new SPHINCSPlus("SHAKE-192s", testDetectionLocation);
        shake.put(new SHAKE(256, testDetectionLocation));
        signatureEnricher.enrich(shake);
        assertThat(shake.asString()).isEqualTo("HashSLH-DSA-SHAKE-192s-SHAKE256");
        assertThat(shake.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.3.43");
    }

    @Test
    void slhDsaWithoutKnownParameterSetGetsNoOid() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), () -> "Bc");
        final SignatureEnricher signatureEnricher = new SignatureEnricher();

        final SPHINCSPlus generic = new SPHINCSPlus(testDetectionLocation);
        signatureEnricher.enrich(generic);
        assertThat(generic.hasChildOfType(Oid.class)).isEmpty();

        // FIPS 205 pairs SHA2-128 parameter sets with SHA-256 only
        final SPHINCSPlus mismatched = new SPHINCSPlus("SHA2-128s", testDetectionLocation);
        mismatched.put(new SHA2(512, testDetectionLocation));
        signatureEnricher.enrich(mismatched);
        assertThat(mismatched.hasChildOfType(Oid.class)).isEmpty();
    }
}
