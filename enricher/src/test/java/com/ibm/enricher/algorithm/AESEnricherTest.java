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
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.CTR;
import com.ibm.mapper.model.mode.CTS;
import com.ibm.mapper.model.mode.EAX;
import com.ibm.mapper.model.mode.ECB;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.GCMSIV;
import com.ibm.mapper.model.mode.KW;
import com.ibm.mapper.model.mode.KWP;
import com.ibm.mapper.model.mode.OCB;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.model.mode.SIV;
import com.ibm.mapper.model.mode.XTS;
import com.ibm.mapper.model.padding.PKCS1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class AESEnricherTest extends TestBase {
    @Test
    void copiedModeBranchesAreEnrichedIndependently() {
        DetectionLocation location =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        AES cbc = new AES(128, new CBC(location), location);
        INode ecb = cbc.deepCopy();
        assertThat(ecb).isExactlyInstanceOf(AES.class);
        ecb.put(new ECB(location));

        AESEnricher enricher = new AESEnricher();
        INode enrichedCbc = enricher.enrich(cbc);
        INode enrichedEcb = enricher.enrich(ecb);

        assertThat(enrichedCbc.asString()).isEqualTo("AES-128-CBC");
        assertThat(enrichedEcb.asString()).isEqualTo("AES-128-ECB");
        assertThat(enrichedCbc.hasChildOfType(Oid.class).orElseThrow().asString())
                .isEqualTo("2.16.840.1.101.3.4.1.2");
        assertThat(enrichedEcb.hasChildOfType(Oid.class).orElseThrow().asString())
                .isEqualTo("2.16.840.1.101.3.4.1.1");
    }

    @Test
    void oid() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final AES aes = new AES(256, new ECB(testDetectionLocation), testDetectionLocation);
        this.logBefore(aes);

        final AESEnricher aesEnricher = new AESEnricher();
        final INode enriched = aesEnricher.enrich(aes);
        this.logAfter(enriched);

        assertThat(enriched.is(BlockCipher.class)).isTrue();
        assertThat(enriched).isInstanceOf(AES.class);
        final AES enrichedAES = (AES) enriched;
        assertThat(enrichedAES.hasChildOfType(Oid.class)).isPresent();
        assertThat(enrichedAES.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.1.41");
    }

    @Test
    void ae() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final AES aes =
                new AES(
                        128,
                        new GCM(testDetectionLocation),
                        new PKCS1(testDetectionLocation),
                        testDetectionLocation);
        this.logBefore(aes);

        final AESEnricher aesEnricher = new AESEnricher();
        final INode enriched = aesEnricher.enrich(aes);
        this.logAfter(enriched);

        assertThat(enriched.is(AuthenticatedEncryption.class)).isTrue();
        assertThat(enriched).isInstanceOf(AES.class);
        final AES enrichedAES = (AES) enriched;
        assertThat(enrichedAES.hasChildOfType(Oid.class)).isPresent();
        assertThat(enrichedAES.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.1.6");
    }

    @Test
    void gcmKeyWrappingRetainsItsExplicitPrimitive() {
        // The mode supplies the OID, while the caller has already identified the primitive.
        AES wrap = new AES(KeyWrap.class, new AES(128, new GCM(LOCATION), LOCATION));
        INode enriched = new AESEnricher().enrich(wrap);

        // Enrichment must leave this distinct from authenticated content encryption.
        assertThat(enriched.getKind()).isEqualTo(KeyWrap.class);
        assertThat(enriched.hasChildOfType(Oid.class).map(INode::asString))
                .contains("2.16.840.1.101.3.4.1.6");
    }

    @Test
    void recastAesDoesNotShareChildrenWithOriginal() {
        DetectionLocation testDetectionLocation =
                new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");
        final AES aes = new AES(128, new GCM(testDetectionLocation), testDetectionLocation);

        final AESEnricher aesEnricher = new AESEnricher();
        final INode enriched = aesEnricher.enrich(aes);

        assertThat(enriched).isInstanceOf(AES.class);
        final AES enrichedAES = (AES) enriched;
        enrichedAES.removeChildOfType(Oid.class);

        assertThat(enrichedAES.hasChildOfType(Oid.class)).isEmpty();
        assertThat(aes.hasChildOfType(Oid.class)).isPresent();
        assertThat(aes.hasChildOfType(Oid.class).get().asString())
                .isEqualTo("2.16.840.1.101.3.4.1.6");
    }

    /** The OIDs that NIST registers for AES, and those IEEE 1619 registers for XTS. */
    @ParameterizedTest
    @CsvSource({
        "128, ECB, 2.16.840.1.101.3.4.1.1",
        "128, CBC, 2.16.840.1.101.3.4.1.2",
        "128, OFB, 2.16.840.1.101.3.4.1.3",
        "128, CFB, 2.16.840.1.101.3.4.1.4",
        "128, CFB128, 2.16.840.1.101.3.4.1.4",
        "128, WRAP, 2.16.840.1.101.3.4.1.5",
        "128, GCM, 2.16.840.1.101.3.4.1.6",
        "128, CCM, 2.16.840.1.101.3.4.1.7",
        "128, WRAP-PAD, 2.16.840.1.101.3.4.1.8",
        "192, ECB, 2.16.840.1.101.3.4.1.21",
        "192, CBC, 2.16.840.1.101.3.4.1.22",
        "192, OFB, 2.16.840.1.101.3.4.1.23",
        "192, CFB, 2.16.840.1.101.3.4.1.24",
        "192, WRAP, 2.16.840.1.101.3.4.1.25",
        "192, GCM, 2.16.840.1.101.3.4.1.26",
        "192, CCM, 2.16.840.1.101.3.4.1.27",
        "192, WRAP-PAD, 2.16.840.1.101.3.4.1.28",
        "256, ECB, 2.16.840.1.101.3.4.1.41",
        "256, CBC, 2.16.840.1.101.3.4.1.42",
        "256, OFB, 2.16.840.1.101.3.4.1.43",
        "256, CFB, 2.16.840.1.101.3.4.1.44",
        "256, WRAP, 2.16.840.1.101.3.4.1.45",
        "256, GCM, 2.16.840.1.101.3.4.1.46",
        "256, CCM, 2.16.840.1.101.3.4.1.47",
        "256, WRAP-PAD, 2.16.840.1.101.3.4.1.48",
        "128, XTS, 1.3.111.2.1619.0.1.1",
        "256, XTS, 1.3.111.2.1619.0.1.2"
    })
    void registeredModesHaveTheirOid(int keyLength, String mode, String oid) {
        assertThat(oidOf(new AES(keyLength, mode(mode), LOCATION))).isEqualTo(oid);
    }

    /**
     * A mode without an OID of its own for the key length gets the OID of AES, never that of
     * another cipher: AES-256-CTR is not AES-256-CFB (.44), and AES-128-CFB8 is not AES-128-CFB.
     */
    @ParameterizedTest
    @CsvSource({
        "128, CTR",
        "192, CTR",
        "256, CTR",
        "128, OCB",
        "256, OCB",
        "128, CFB1",
        "128, CFB8",
        "256, CFB8",
        "128, OFB64",
        "192, XTS",
        "128, CTS"
    })
    void modesWithoutAnOidGetTheOidOfAes(int keyLength, String mode) {
        assertThat(oidOf(new AES(keyLength, mode(mode), LOCATION))).isEqualTo(BASE_OID);
    }

    @ParameterizedTest
    @ValueSource(strings = {"GCM", "CCM", "GCM-SIV", "OCB", "SIV", "EAX"})
    void aeadModesAreAuthenticatedEncryption(String mode) {
        final INode enriched = new AESEnricher().enrich(new AES(mode(mode), LOCATION));
        assertThat(enriched.getKind()).isEqualTo(AuthenticatedEncryption.class);
        assertThat(enriched.asString()).isEqualTo("AES-" + mode);
    }

    @ParameterizedTest
    @ValueSource(strings = {"ECB", "CBC", "CTR", "CFB", "OFB", "CTS", "XTS", "WRAP"})
    void otherModesStayBlockCiphers(String mode) {
        final INode enriched = new AESEnricher().enrich(new AES(mode(mode), LOCATION));
        assertThat(enriched.getKind()).isEqualTo(BlockCipher.class);
    }

    @Test
    void aFeedbackGivenAsABlockSizeIsTheFeedbackOfTheMode() {
        // The JCA mapper reads AES/CFB8/NoPadding as CFB with a block size of 8.
        final CFB cfb8 = new CFB(LOCATION);
        cfb8.put(new BlockSize(8, LOCATION));
        assertThat(oidOf(new AES(128, cfb8, LOCATION))).isEqualTo(BASE_OID);

        final CFB cfb128 = new CFB(LOCATION);
        cfb128.put(new BlockSize(128, LOCATION));
        assertThat(oidOf(new AES(128, cfb128, LOCATION))).isEqualTo("2.16.840.1.101.3.4.1.4");
    }

    @Test
    void aKeyLengthOrModeAloneGetsTheOidOfAes() {
        assertThat(oidOf(new AES(256, LOCATION))).isEqualTo(BASE_OID);
        assertThat(oidOf(new AES(new CBC(LOCATION), LOCATION))).isEqualTo(BASE_OID);
        assertThat(oidOf(new AES(LOCATION))).isEqualTo(BASE_OID);
    }

    private static final String BASE_OID = "2.16.840.1.101.3.4.1";

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "jdk");

    @Nonnull
    private static String oidOf(@Nonnull AES aes) {
        return new AESEnricher().enrich(aes).hasChildOfType(Oid.class).orElseThrow().asString();
    }

    @Nonnull
    private static Mode mode(@Nonnull String name) {
        return switch (name) {
            case "ECB" -> new ECB(LOCATION);
            case "CBC" -> new CBC(LOCATION);
            case "OFB" -> new OFB(LOCATION);
            case "OFB64" -> new OFB(64, LOCATION);
            case "CFB" -> new CFB(LOCATION);
            case "CFB1" -> new CFB(1, LOCATION);
            case "CFB8" -> new CFB(8, LOCATION);
            case "CFB128" -> new CFB(128, LOCATION);
            case "WRAP" -> new KW(LOCATION);
            case "WRAP-PAD" -> new KWP(LOCATION);
            case "GCM" -> new GCM(LOCATION);
            case "CCM" -> new CCM(LOCATION);
            case "XTS" -> new XTS(LOCATION);
            case "CTR" -> new CTR(LOCATION);
            case "OCB" -> new OCB(LOCATION);
            case "GCM-SIV" -> new GCMSIV(LOCATION);
            case "SIV" -> new SIV(LOCATION);
            case "EAX" -> new EAX(LOCATION);
            case "CTS" -> new CTS(LOCATION);
            default -> throw new IllegalArgumentException(name);
        };
    }
}
