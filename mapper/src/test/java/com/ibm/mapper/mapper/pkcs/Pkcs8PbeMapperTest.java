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
package com.ibm.mapper.mapper.pkcs;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.mapper.jca.JcaPasswordBasedEncryptionMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.Cipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.PasswordBasedEncryption;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.algorithms.PBES1;
import com.ibm.mapper.model.algorithms.PBES2;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.algorithms.PKCS12PBE;
import com.ibm.mapper.model.algorithms.Scrypt;
import com.ibm.mapper.utils.DetectionLocation;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;

class Pkcs8PbeMapperTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("keys/pbes2.pem", 1, 0);
    private static final String PBES2_OID = "1.2.840.113549.1.5.13";
    private static final String PBKDF2_OID = "1.2.840.113549.1.5.12";
    private static final String SCRYPT_OID = "1.3.6.1.4.1.11591.4.11";
    private static final String AES_256_CBC = "2.16.840.1.101.3.4.1.42";
    private final Pkcs8PbeMapper mapper = new Pkcs8PbeMapper();

    @ParameterizedTest
    @CsvSource({
        "1.2.840.113549.2.7, SHA-1",
        "1.2.840.113549.2.8, SHA-224",
        "1.2.840.113549.2.9, SHA-256",
        "1.2.840.113549.2.10, SHA-384",
        "1.2.840.113549.2.11, SHA-512",
        "1.2.840.113549.2.12, SHA-512/224",
        "1.2.840.113549.2.13, SHA-512/256",
        "2.16.840.1.101.3.4.2.13, SHA3-224",
        "2.16.840.1.101.3.4.2.14, SHA3-256",
        "2.16.840.1.101.3.4.2.15, SHA3-384",
        "2.16.840.1.101.3.4.2.16, SHA3-512"
    })
    void recordsEachIdentifierOnThePartOfPbes2ItNames(String prfOid, String digest) {
        Algorithm scheme =
                mapper.parse(PBES2_OID, PBKDF2_OID, prfOid, AES_256_CBC, LOCATION).orElseThrow();
        assertThat(scheme).isInstanceOf(PBES2.class);
        assertThat(scheme.asString()).isEqualTo("PBES2-AES-256-CBC");
        assertOid(scheme, PBES2_OID);
        assertThat(scheme.getChildren())
                .containsOnlyKeys(
                        Oid.class, PasswordBasedKeyDerivationFunction.class, BlockCipher.class);

        INode kdf = scheme.hasChildOfType(PasswordBasedKeyDerivationFunction.class).orElseThrow();
        assertThat(kdf).isInstanceOf(PBKDF2.class);
        assertThat(kdf.asString()).isEqualTo("PBKDF2-HMAC-" + digest);
        assertOid(kdf, PBKDF2_OID);
        INode mac = kdf.hasChildOfType(Mac.class).orElseThrow();
        assertOid(mac, prfOid);
        assertThat(mac.hasChildOfType(MessageDigest.class).map(INode::asString)).contains(digest);

        INode cipher = scheme.hasChildOfType(BlockCipher.class).orElseThrow();
        assertThat(cipher.asString()).isEqualTo("AES-256-CBC");
        assertOid(cipher, AES_256_CBC);
    }

    @Test
    void defaultsAnAbsentPbkdf2PrfToHmacSha1() {
        Algorithm scheme =
                mapper.parse(PBES2_OID, PBKDF2_OID, null, AES_256_CBC, LOCATION).orElseThrow();
        INode kdf = scheme.hasChildOfType(PasswordBasedKeyDerivationFunction.class).orElseThrow();
        assertThat(kdf.asString()).isEqualTo("PBKDF2-HMAC-SHA-1");
        assertOid(kdf.hasChildOfType(Mac.class).orElseThrow(), "1.2.840.113549.2.7");
    }

    @ParameterizedTest
    @CsvSource({
        "2.16.840.1.101.3.4.1.2, AES-128-CBC",
        "2.16.840.1.101.3.4.1.22, AES-192-CBC",
        "2.16.840.1.101.3.4.1.42, AES-256-CBC",
        "2.16.840.1.101.3.4.1.6, AES-128-GCM",
        "2.16.840.1.101.3.4.1.26, AES-192-GCM",
        "2.16.840.1.101.3.4.1.46, AES-256-GCM",
        "1.3.14.3.2.7, DES-56-CBC",
        "1.2.840.113549.3.7, DESede168-CBC",
        "1.2.840.113549.3.2, RC2-CBC",
        "1.2.840.113549.3.9, RC5-CBC"
    })
    void mapsPbes2CiphersWithScryptAndNoPrf(String cipherOid, String name) {
        Algorithm scheme =
                mapper.parse(PBES2_OID, SCRYPT_OID, null, cipherOid, LOCATION).orElseThrow();
        INode cipher = scheme.hasChildOfType(BlockCipher.class).orElseThrow();
        assertThat(cipher.asString()).isEqualTo(name);
        assertOid(cipher, cipherOid);
        INode kdf = scheme.hasChildOfType(PasswordBasedKeyDerivationFunction.class).orElseThrow();
        assertThat(kdf).isInstanceOf(Scrypt.class);
        assertThat(kdf.asString()).isEqualTo("scrypt");
        assertThat(kdf.hasChildOfType(Mac.class)).isEmpty();
        assertOid(kdf, SCRYPT_OID);
    }

    @ParameterizedTest
    @CsvSource({
        "1.2.840.113549.1.5.1, PBEWithMD2AndDES",
        "1.2.840.113549.1.5.3, PBEWithMD5AndDES",
        "1.2.840.113549.1.5.4, PBEWithMD2AndRC2",
        "1.2.840.113549.1.5.6, PBEWithMD5AndRC2",
        "1.2.840.113549.1.5.10, PBEWithSHA1AndDES",
        "1.2.840.113549.1.5.11, PBEWithSHA1AndRC2"
    })
    void matchesTheJcaPbes1SchemeAndRecordsItsOid(String oid, String jcaName) {
        Algorithm scheme = mapper.parse(oid, LOCATION).orElseThrow();
        PasswordBasedEncryption expected =
                new JcaPasswordBasedEncryptionMapper().parse(jcaName, LOCATION).orElseThrow();
        assertThat(scheme).isInstanceOf(PBES1.class);
        assertThat(scheme.asString()).isEqualTo(expected.asString());
        assertOid(scheme, oid);
    }

    @ParameterizedTest
    @CsvSource({
        "1.2.840.113549.1.12.1.1, RC4-128, 128",
        "1.2.840.113549.1.12.1.2, RC4-40, 40",
        "1.2.840.113549.1.12.1.3, DESede168-CBC, 168",
        "1.2.840.113549.1.12.1.4, DESede112-CBC, 112",
        "1.2.840.113549.1.12.1.5, RC2-128-CBC, 128",
        "1.2.840.113549.1.12.1.6, RC2-40-CBC, 40"
    })
    void pkcs12FixesTheDigestCipherAndKeyLength(String oid, String cipherName, int bits) {
        Algorithm scheme = mapper.parse(oid, null, null, null, LOCATION).orElseThrow();
        assertThat(scheme).isInstanceOf(PKCS12PBE.class);
        assertOid(scheme, oid);
        PKCS12PBE pkcs12 = (PKCS12PBE) scheme;
        assertThat(pkcs12.getDigest().map(INode::asString)).contains("SHA-1");
        Cipher cipher = pkcs12.getCipher().orElseThrow();
        assertThat(cipher.asString()).isEqualTo(cipherName);
        assertThat(cipher.getKeyLength().map(KeyLength::getValue)).contains(bits);
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(
            strings = {"1.2.840.113549.1.5", "1.2.840.113549.1.12.1.7", "1.2.3.4", "aes256-ctr"})
    void rejectsUnknownSchemes(String scheme) {
        assertThat(mapper.parse(scheme, LOCATION)).isEmpty();
        assertThat(mapper.parse(scheme, PBKDF2_OID, null, AES_256_CBC, LOCATION)).isEmpty();
    }

    @Test
    void rejectsIncompleteOrUnknownParametersRatherThanGuessing() {
        String unknown = "1.2.3.4";
        assertThat(mapper.parse(PBES2_OID, LOCATION)).isEmpty();
        assertThat(mapper.parse(PBES2_OID, null, null, AES_256_CBC, LOCATION)).isEmpty();
        assertThat(mapper.parse(PBES2_OID, PBKDF2_OID, null, null, LOCATION)).isEmpty();
        assertThat(mapper.parse(PBES2_OID, unknown, null, AES_256_CBC, LOCATION)).isEmpty();
        assertThat(mapper.parse(PBES2_OID, PBKDF2_OID, unknown, AES_256_CBC, LOCATION)).isEmpty();
        assertThat(mapper.parse(PBES2_OID, PBKDF2_OID, "", AES_256_CBC, LOCATION)).isEmpty();
        assertThat(mapper.parse(PBES2_OID, PBKDF2_OID, null, unknown, LOCATION)).isEmpty();
        assertThat(mapper.parse(PBES2_OID, SCRYPT_OID, "1.2.840.113549.2.9", AES_256_CBC, LOCATION))
                .isEmpty();
    }

    private static void assertOid(INode node, String oid) {
        assertThat(node.hasChildOfType(Oid.class)).contains(new Oid(oid, LOCATION));
    }
}
