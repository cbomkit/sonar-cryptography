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

import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.StreamCipher;
import com.ibm.mapper.model.algorithms.DESX;
import com.ibm.mapper.model.algorithms.StitchedCipher;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class OpenSslCipherMapperTest {

    private static final DetectionLocation LOCATION =
            new DetectionLocation("testfile", 1, 1, List.of("test"), "openssl");

    private final OpenSslCipherMapper mapper = new OpenSslCipherMapper();

    private static final Map<String, Class<? extends INode>> KINDS =
            Map.of(
                    "BlockCipher", BlockCipher.class,
                    "KeyWrap", KeyWrap.class,
                    "StreamCipher", StreamCipher.class,
                    "AuthenticatedEncryption", AuthenticatedEncryption.class);

    /**
     * Every function of the coverage profile that returns a cipher, with the cipher it returns. AES
     * in GCM and CCM is a block cipher here: the AES enricher makes it authenticated encryption.
     */
    @ParameterizedTest
    @CsvSource({
        "EVP_aes_128_cbc, AES-128-CBC, BlockCipher",
        "EVP_aes_128_cbc_hmac_sha1, AES-128-CBC-HMAC-SHA1, AuthenticatedEncryption",
        "EVP_aes_128_cbc_hmac_sha256, AES-128-CBC-HMAC-SHA256, AuthenticatedEncryption",
        "EVP_aes_128_ccm, AES-128-CCM, BlockCipher",
        "EVP_aes_128_cfb1, AES-128-CFB1, BlockCipher",
        "EVP_aes_128_cfb128, AES-128-CFB, BlockCipher",
        "EVP_aes_128_cfb8, AES-128-CFB8, BlockCipher",
        "EVP_aes_128_ctr, AES-128-CTR, BlockCipher",
        "EVP_aes_128_ecb, AES-128-ECB, BlockCipher",
        "EVP_aes_128_gcm, AES-128-GCM, BlockCipher",
        "EVP_aes_128_ocb, AES-128-OCB, BlockCipher",
        "EVP_aes_128_ofb, AES-128-OFB, BlockCipher",
        "EVP_aes_128_wrap, AES-128-WRAP, BlockCipher",
        "EVP_aes_128_wrap_pad, AES-128-WRAP-PAD, BlockCipher",
        "EVP_aes_128_xts, AES-128-XTS, BlockCipher",
        "EVP_aes_192_cbc, AES-192-CBC, BlockCipher",
        "EVP_aes_192_ccm, AES-192-CCM, BlockCipher",
        "EVP_aes_192_cfb1, AES-192-CFB1, BlockCipher",
        "EVP_aes_192_cfb128, AES-192-CFB, BlockCipher",
        "EVP_aes_192_cfb8, AES-192-CFB8, BlockCipher",
        "EVP_aes_192_ctr, AES-192-CTR, BlockCipher",
        "EVP_aes_192_ecb, AES-192-ECB, BlockCipher",
        "EVP_aes_192_gcm, AES-192-GCM, BlockCipher",
        "EVP_aes_192_ocb, AES-192-OCB, BlockCipher",
        "EVP_aes_192_ofb, AES-192-OFB, BlockCipher",
        "EVP_aes_192_wrap, AES-192-WRAP, BlockCipher",
        "EVP_aes_192_wrap_pad, AES-192-WRAP-PAD, BlockCipher",
        "EVP_aes_256_cbc, AES-256-CBC, BlockCipher",
        "EVP_aes_256_cbc_hmac_sha1, AES-256-CBC-HMAC-SHA1, AuthenticatedEncryption",
        "EVP_aes_256_cbc_hmac_sha256, AES-256-CBC-HMAC-SHA256, AuthenticatedEncryption",
        "EVP_aes_256_ccm, AES-256-CCM, BlockCipher",
        "EVP_aes_256_cfb1, AES-256-CFB1, BlockCipher",
        "EVP_aes_256_cfb128, AES-256-CFB, BlockCipher",
        "EVP_aes_256_cfb8, AES-256-CFB8, BlockCipher",
        "EVP_aes_256_ctr, AES-256-CTR, BlockCipher",
        "EVP_aes_256_ecb, AES-256-ECB, BlockCipher",
        "EVP_aes_256_gcm, AES-256-GCM, BlockCipher",
        "EVP_aes_256_ocb, AES-256-OCB, BlockCipher",
        "EVP_aes_256_ofb, AES-256-OFB, BlockCipher",
        "EVP_aes_256_wrap, AES-256-WRAP, BlockCipher",
        "EVP_aes_256_wrap_pad, AES-256-WRAP-PAD, BlockCipher",
        "EVP_aes_256_xts, AES-256-XTS, BlockCipher",
        "EVP_aria_128_cbc, ARIA-128-CBC, BlockCipher",
        "EVP_aria_128_ccm, ARIA-128-CCM, BlockCipher",
        "EVP_aria_128_cfb1, ARIA-128-CFB1, BlockCipher",
        "EVP_aria_128_cfb128, ARIA-128-CFB, BlockCipher",
        "EVP_aria_128_cfb8, ARIA-128-CFB8, BlockCipher",
        "EVP_aria_128_ctr, ARIA-128-CTR, BlockCipher",
        "EVP_aria_128_ecb, ARIA-128-ECB, BlockCipher",
        "EVP_aria_128_gcm, ARIA-128-GCM, BlockCipher",
        "EVP_aria_128_ofb, ARIA-128-OFB, BlockCipher",
        "EVP_aria_192_cbc, ARIA-192-CBC, BlockCipher",
        "EVP_aria_192_ccm, ARIA-192-CCM, BlockCipher",
        "EVP_aria_192_cfb1, ARIA-192-CFB1, BlockCipher",
        "EVP_aria_192_cfb128, ARIA-192-CFB, BlockCipher",
        "EVP_aria_192_cfb8, ARIA-192-CFB8, BlockCipher",
        "EVP_aria_192_ctr, ARIA-192-CTR, BlockCipher",
        "EVP_aria_192_ecb, ARIA-192-ECB, BlockCipher",
        "EVP_aria_192_gcm, ARIA-192-GCM, BlockCipher",
        "EVP_aria_192_ofb, ARIA-192-OFB, BlockCipher",
        "EVP_aria_256_cbc, ARIA-256-CBC, BlockCipher",
        "EVP_aria_256_ccm, ARIA-256-CCM, BlockCipher",
        "EVP_aria_256_cfb1, ARIA-256-CFB1, BlockCipher",
        "EVP_aria_256_cfb128, ARIA-256-CFB, BlockCipher",
        "EVP_aria_256_cfb8, ARIA-256-CFB8, BlockCipher",
        "EVP_aria_256_ctr, ARIA-256-CTR, BlockCipher",
        "EVP_aria_256_ecb, ARIA-256-ECB, BlockCipher",
        "EVP_aria_256_gcm, ARIA-256-GCM, BlockCipher",
        "EVP_aria_256_ofb, ARIA-256-OFB, BlockCipher",
        "EVP_bf_cbc, Blowfish-CBC, BlockCipher",
        "EVP_bf_cfb64, Blowfish-CFB, BlockCipher",
        "EVP_bf_ecb, Blowfish-ECB, BlockCipher",
        "EVP_bf_ofb, Blowfish-OFB, BlockCipher",
        "EVP_camellia_128_cbc, CAMELLIA-128-CBC, BlockCipher",
        "EVP_camellia_128_cfb1, CAMELLIA-128-CFB1, BlockCipher",
        "EVP_camellia_128_cfb128, CAMELLIA-128-CFB, BlockCipher",
        "EVP_camellia_128_cfb8, CAMELLIA-128-CFB8, BlockCipher",
        "EVP_camellia_128_ctr, CAMELLIA-128-CTR, BlockCipher",
        "EVP_camellia_128_ecb, CAMELLIA-128-ECB, BlockCipher",
        "EVP_camellia_128_ofb, CAMELLIA-128-OFB, BlockCipher",
        "EVP_camellia_192_cbc, CAMELLIA-192-CBC, BlockCipher",
        "EVP_camellia_192_cfb1, CAMELLIA-192-CFB1, BlockCipher",
        "EVP_camellia_192_cfb128, CAMELLIA-192-CFB, BlockCipher",
        "EVP_camellia_192_cfb8, CAMELLIA-192-CFB8, BlockCipher",
        "EVP_camellia_192_ctr, CAMELLIA-192-CTR, BlockCipher",
        "EVP_camellia_192_ecb, CAMELLIA-192-ECB, BlockCipher",
        "EVP_camellia_192_ofb, CAMELLIA-192-OFB, BlockCipher",
        "EVP_camellia_256_cbc, CAMELLIA-256-CBC, BlockCipher",
        "EVP_camellia_256_cfb1, CAMELLIA-256-CFB1, BlockCipher",
        "EVP_camellia_256_cfb128, CAMELLIA-256-CFB, BlockCipher",
        "EVP_camellia_256_cfb8, CAMELLIA-256-CFB8, BlockCipher",
        "EVP_camellia_256_ctr, CAMELLIA-256-CTR, BlockCipher",
        "EVP_camellia_256_ecb, CAMELLIA-256-ECB, BlockCipher",
        "EVP_camellia_256_ofb, CAMELLIA-256-OFB, BlockCipher",
        "EVP_cast5_cbc, CAST5-CBC, BlockCipher",
        "EVP_cast5_cfb64, CAST5-CFB, BlockCipher",
        "EVP_cast5_ecb, CAST5-ECB, BlockCipher",
        "EVP_cast5_ofb, CAST5-OFB, BlockCipher",
        "EVP_chacha20, ChaCha20, StreamCipher",
        "EVP_chacha20_poly1305, ChaCha20-Poly1305, AuthenticatedEncryption",
        "EVP_des_cbc, DES-56-CBC, BlockCipher",
        "EVP_des_cfb1, DES-56-CFB1, BlockCipher",
        "EVP_des_cfb64, DES-56-CFB, BlockCipher",
        "EVP_des_cfb8, DES-56-CFB8, BlockCipher",
        "EVP_des_ecb, DES-56-ECB, BlockCipher",
        "EVP_des_ede, 3DES-112-ECB, BlockCipher",
        "EVP_des_ede3, 3DES-168-ECB, BlockCipher",
        "EVP_des_ede3_cbc, 3DES-168-CBC, BlockCipher",
        "EVP_des_ede3_cfb1, 3DES-168-CFB1, BlockCipher",
        "EVP_des_ede3_cfb64, 3DES-168-CFB, BlockCipher",
        "EVP_des_ede3_cfb8, 3DES-168-CFB8, BlockCipher",
        "EVP_des_ede3_ecb, 3DES-168-ECB, BlockCipher",
        "EVP_des_ede3_ofb, 3DES-168-OFB, BlockCipher",
        "EVP_des_ede3_wrap, 3DES-168-WRAP, KeyWrap",
        "EVP_des_ede_cbc, 3DES-112-CBC, BlockCipher",
        "EVP_des_ede_cfb64, 3DES-112-CFB, BlockCipher",
        "EVP_des_ede_ecb, 3DES-112-ECB, BlockCipher",
        "EVP_des_ede_ofb, 3DES-112-OFB, BlockCipher",
        "EVP_des_ofb, DES-56-OFB, BlockCipher",
        "EVP_desx_cbc, DESX-184-CBC, BlockCipher",
        "EVP_idea_cbc, IDEA-CBC, BlockCipher",
        "EVP_idea_cfb64, IDEA-CFB, BlockCipher",
        "EVP_idea_ecb, IDEA-ECB, BlockCipher",
        "EVP_idea_ofb, IDEA-OFB, BlockCipher",
        "EVP_rc2_40_cbc, RC2-40-CBC, BlockCipher",
        "EVP_rc2_64_cbc, RC2-64-CBC, BlockCipher",
        "EVP_rc2_cbc, RC2-CBC, BlockCipher",
        "EVP_rc2_cfb64, RC2-CFB, BlockCipher",
        "EVP_rc2_ecb, RC2-ECB, BlockCipher",
        "EVP_rc2_ofb, RC2-OFB, BlockCipher",
        "EVP_rc4, RC4, StreamCipher",
        "EVP_rc4_40, RC4-40, StreamCipher",
        "EVP_rc4_hmac_md5, RC4-HMAC-MD5, AuthenticatedEncryption",
        "EVP_rc5_32_12_16_cbc, RC5-CBC, BlockCipher",
        "EVP_rc5_32_12_16_cfb64, RC5-CFB, BlockCipher",
        "EVP_rc5_32_12_16_ecb, RC5-ECB, BlockCipher",
        "EVP_rc5_32_12_16_ofb, RC5-OFB, BlockCipher",
        "EVP_seed_cbc, SEED-128-CBC, BlockCipher",
        "EVP_seed_cfb128, SEED-128-CFB, BlockCipher",
        "EVP_seed_ecb, SEED-128-ECB, BlockCipher",
        "EVP_seed_ofb, SEED-128-OFB, BlockCipher",
        "EVP_sm4_cbc, SM4-CBC, BlockCipher",
        "EVP_sm4_cfb128, SM4-CFB, BlockCipher",
        "EVP_sm4_ctr, SM4-CTR, BlockCipher",
        "EVP_sm4_ecb, SM4-ECB, BlockCipher",
        "EVP_sm4_ofb, SM4-OFB, BlockCipher"
    })
    void mapsEveryFunctionThatReturnsACipher(String function, String cipher, String kind) {
        final Optional<INode> mapped = mapper.parseFunction(function, LOCATION);

        assertThat(mapped).isPresent();
        assertThat(mapped.get().asString()).isEqualTo(cipher);
        assertThat(mapped.get().getKind()).isEqualTo(KINDS.get(kind));
    }

    /** A function maps as the name of the cipher it returns. */
    @Test
    void aFunctionIsTheCipherOfItsName() {
        for (String function : OpenSslCipherMapper.functions()) {
            final String name = OpenSslCipherMapper.nameOfFunction(function).orElseThrow();
            final Optional<String> byFunction =
                    mapper.parseFunction(function, LOCATION).map(INode::asString);
            assertThat(byFunction).as(function).isPresent();
            assertThat(byFunction)
                    .as(function)
                    .isEqualTo(mapper.parse(name, LOCATION).map(INode::asString));
            // the cipher a function returns is in the built-in table, by its name
            assertThat(mapper.parseByName(name, LOCATION).map(INode::asString))
                    .as(function)
                    .isEqualTo(byFunction);
        }
    }

    /**
     * The aliases the providers register beside a cipher's name, and those {@code c_allc.c} adds,
     * are the same cipher, compared without case.
     */
    @ParameterizedTest
    @CsvSource({
        "AES128, AES-128-CBC",
        "aes256, AES-256-CBC",
        "id-aes256-GCM, AES-256-GCM",
        "id-aes128-CCM, AES-128-CCM",
        "id-aes192-wrap, AES-192-WRAP",
        "AES256-WRAP-PAD, AES-256-WRAP-PAD",
        "aes128-wrap-pad, AES-128-WRAP-PAD",
        "ARIA192, ARIA-192-CBC",
        "camellia256, CAMELLIA-256-CBC",
        "DES, DES-56-CBC",
        "DES3, 3DES-168-CBC",
        "des-ede3, 3DES-168-ECB",
        "DES-EDE, 3DES-112-ECB",
        "id-smime-alg-CMS3DESwrap, 3DES-168-WRAP",
        "des3-wrap, 3DES-168-WRAP",
        "DESX, DESX-184-CBC",
        "SM4, SM4-CBC",
        "SM4-OFB128, SM4-OFB",
        "SEED-CFB128, SEED-128-CFB",
        "BF, Blowfish-CBC",
        "blowfish, Blowfish-CBC",
        "CAST, CAST5-CBC",
        "cast-cbc, CAST5-CBC",
        "IDEA-CFB64, IDEA-CFB",
        "RC2-128, RC2-CBC",
        "rc2-40, RC2-40-CBC",
        "RC5, RC5-CBC",
        "chacha20-poly1305, ChaCha20-Poly1305",
        "aes-128-cbc-hmac-sha1, AES-128-CBC-HMAC-SHA1"
    })
    void mapsTheAliasesOfACipher(String alias, String cipher) {
        assertThat(mapper.parse(alias, LOCATION).map(INode::asString)).contains(cipher);
    }

    /**
     * A name OpenSSL does not register, for which {@code EVP_CIPHER_fetch} returns NULL, maps to
     * nothing: the 128-bit CFB of AES is {@code AES-128-CFB}, RC5 is fetched without its word size
     * and rounds, and {@code NULL} encrypts nothing.
     */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "AES-128-CFB128",
                "BF-CFB64",
                "RC5-32-12-16-CBC",
                "DES-EDE3-WRAP",
                "AES-512-GCM",
                "ROT13",
                "NULL",
                "AES-128-WRAP-INV",
                "AES-128-CBC-HMAC-SHA1-ETM",
                "AES-192-CBC-HMAC-SHA1",
                "EVP_aes_128_cbc",
                " AES-128-CBC",
                ""
            })
    void mapsNoOtherName(String name) {
        assertThat(mapper.parse(name, LOCATION)).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"EVP_enc_null", "EVP_aes_512_gcm", "AES-128-CBC", "EVP_aes_128_cfb"})
    void mapsNoOtherFunction(String function) {
        assertThat(mapper.parseFunction(function, LOCATION)).isEmpty();
    }

    @Test
    void mapsNull() {
        assertThat(mapper.parse(null, LOCATION)).isEmpty();
        assertThat(mapper.parseFunction(null, LOCATION)).isEmpty();
    }

    /**
     * {@code EVP_get_cipherbyname} returns NULL for a cipher only a provider implements, which
     * {@code EVP_CIPHER_fetch} returns.
     */
    @ParameterizedTest
    @ValueSource(
            strings = {
                "AES-128-SIV",
                "AES-192-GCM-SIV",
                "AES-256-CBC-CTS",
                "CAMELLIA-128-CBC-CTS",
                "SM4-GCM",
                "SM4-CCM",
                "SM4-XTS"
            })
    void getCipherByNameMapsNoCipherOnlyAProviderImplements(String name) {
        assertThat(mapper.parse(name, LOCATION)).isPresent();
        assertThat(mapper.parseByName(name, LOCATION)).isEmpty();
    }

    /** 3.x looks an alias up in the names of the providers, which return the built-in cipher. */
    @ParameterizedTest
    @CsvSource({
        "aes128, AES-128-CBC",
        "id-aes256-GCM, AES-256-GCM",
        "DES3, 3DES-168-CBC",
        "SM4-OFB128, SM4-OFB",
        "IDEA-CFB64, IDEA-CFB",
        "RC4-HMAC-MD5, RC4-HMAC-MD5"
    })
    void getCipherByNameMapsTheAliasesOfABuiltInCipher(String alias, String cipher) {
        assertThat(mapper.parseByName(alias, LOCATION).map(INode::asString)).contains(cipher);
    }

    @Test
    void getCipherByNameMapsNoOtherName() {
        assertThat(mapper.parseByName("AES-128-CFB128", LOCATION)).isEmpty();
        assertThat(mapper.parseByName("NULL", LOCATION)).isEmpty();
        assertThat(mapper.parseByName(null, LOCATION)).isEmpty();
    }

    /** A cipher whose key length is fixed, or named, states it. */
    @ParameterizedTest
    @CsvSource({
        "IDEA-CBC, 128",
        "SM4-GCM, 128",
        "SEED-CBC, 128",
        "ChaCha20, 256",
        "ChaCha20-Poly1305, 256",
        "DES-EDE-CBC, 112",
        "DES-EDE3-CBC, 168",
        "DES-CBC, 56",
        "DESX-CBC, 184",
        "RC2-40-CBC, 40",
        "RC2-64-CBC, 64",
        "RC4-40, 40",
        "AES-192-GCM, 192"
    })
    void statesAFixedKeyLength(String name, int keyLength) {
        final INode cipher = mapper.parse(name, LOCATION).orElseThrow();
        assertThat(cipher.hasChildOfType(KeyLength.class).map(INode::asString))
                .contains(String.valueOf(keyLength));
    }

    /** A cipher whose key OpenSSL lets the program choose has no key length. */
    @ParameterizedTest
    @ValueSource(strings = {"RC4", "RC2-CBC", "RC5-CBC", "BF-CBC", "CAST5-CBC"})
    void claimsNoKeyLengthThatIsVariable(String name) {
        final INode cipher = mapper.parse(name, LOCATION).orElseThrow();
        assertThat(cipher.hasChildOfType(KeyLength.class)).isEmpty();
    }

    @Test
    void recordsTheFeedbackWidthOnTheMode() {
        final INode cfb8 = mapper.parse("AES-192-CFB8", LOCATION).orElseThrow();
        final Mode mode = (Mode) cfb8.hasChildOfType(Mode.class).orElseThrow();
        assertThat(mode.getBlockSize()).map(BlockSize::getValue).contains(8);

        // CFB without a width is the block of the cipher
        final INode cfb = mapper.parse("AES-192-CFB", LOCATION).orElseThrow();
        assertThat(((Mode) cfb.hasChildOfType(Mode.class).orElseThrow()).getBlockSize()).isEmpty();
    }

    @Test
    void aStitchedCipherIsItsCipherAndItsMac() {
        final INode stitched = mapper.parse("AES-256-CBC-HMAC-SHA256", LOCATION).orElseThrow();
        assertThat(stitched).isInstanceOf(StitchedCipher.class);
        assertThat(stitched.hasChildOfType(BlockCipher.class).map(INode::asString))
                .contains("AES-256-CBC");
        assertThat(stitched.hasChildOfType(Mac.class).map(INode::asString))
                .contains("HMAC-SHA-256");

        final INode rc4 = mapper.parse("RC4-HMAC-MD5", LOCATION).orElseThrow();
        assertThat(rc4.hasChildOfType(StreamCipher.class).map(INode::asString)).contains("RC4");
        assertThat(rc4.hasChildOfType(Mac.class).map(INode::asString)).contains("HMAC-MD5");
    }

    @Test
    void desXIsItsOwnCipher() {
        final INode desx = mapper.parse("DESX-CBC", LOCATION).orElseThrow();
        assertThat(desx).isInstanceOf(DESX.class);
        assertThat(desx.hasChildOfType(KeyLength.class).map(INode::asString)).contains("184");
    }

    /** The model is a tree that enrichment changes, so each lookup has one of its own. */
    @Test
    void returnsANewCipherEachTime() {
        final INode first = mapper.parse("AES-128-GCM", LOCATION).orElseThrow();
        final INode second = mapper.parse("AES-128-GCM", LOCATION).orElseThrow();
        assertThat(first).isNotSameAs(second);
        first.removeChildOfType(Mode.class);
        assertThat(second.hasChildOfType(Mode.class)).isPresent();
    }
}
