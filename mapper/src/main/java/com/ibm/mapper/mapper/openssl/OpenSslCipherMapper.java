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

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.Aria;
import com.ibm.mapper.model.algorithms.Blowfish;
import com.ibm.mapper.model.algorithms.Camellia;
import com.ibm.mapper.model.algorithms.ChaCha20;
import com.ibm.mapper.model.algorithms.ChaCha20Poly1305;
import com.ibm.mapper.model.algorithms.DES;
import com.ibm.mapper.model.algorithms.DESX;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.IDEA;
import com.ibm.mapper.model.algorithms.MD5;
import com.ibm.mapper.model.algorithms.RC2;
import com.ibm.mapper.model.algorithms.RC4;
import com.ibm.mapper.model.algorithms.RC5;
import com.ibm.mapper.model.algorithms.SEED;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SM4;
import com.ibm.mapper.model.algorithms.StitchedCipher;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.algorithms.cast.CAST128;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.CTR;
import com.ibm.mapper.model.mode.CTS;
import com.ibm.mapper.model.mode.ECB;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.GCMSIV;
import com.ibm.mapper.model.mode.KW;
import com.ibm.mapper.model.mode.KWP;
import com.ibm.mapper.model.mode.OCB;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.model.mode.SIV;
import com.ibm.mapper.model.mode.XTS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Collections;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps OpenSSL's symmetric ciphers to the model, from the ways a program names one.
 *
 * <ul>
 *   <li>{@link #parse}: a name {@code EVP_CIPHER_fetch} accepts, such as {@code AES-256-GCM},
 *       {@code id-aes256-GCM} or {@code AES256}.
 *   <li>{@link #parseByName}: a name {@code EVP_get_cipherbyname} accepts. It returns only a cipher
 *       of the built-in table that {@code EVP_add_cipher} fills, so a cipher only a provider
 *       implements, such as {@code AES-128-SIV}, {@code AES-128-GCM-SIV}, the {@code CBC-CTS}
 *       ciphers or {@code SM4-GCM}, maps to nothing.
 *   <li>{@link #parseFunction}: a function that returns the cipher, such as {@code
 *       EVP_aes_256_gcm}, as the name of the cipher it returns.
 * </ul>
 *
 * <p>The names are those the providers of OpenSSL 3.6.0 register, read from the cipher tables of
 * {@code providers/defltprov.c} and {@code providers/legacyprov.c} with the names of {@code
 * providers/implementations/include/prov/names.h}, together with the short and long names of the
 * cipher objects and the aliases of {@code crypto/evp/c_allc.c}. Names are compared without case,
 * as OpenSSL compares them since 1.1.1; 1.1.0 compared them with case. {@code EVP_get_cipherbyname}
 * of 3.x also accepts the names of the providers, which 1.1.x does not know, such as {@code
 * SM4-OFB128}. A name OpenSSL does not register maps to nothing, as the call then returns NULL. The
 * OIDs the providers register as names, such as {@code 2.16.840.1.101.3.4.1.2}, are not mapped yet.
 *
 * <p>A cipher states a key length where it is fixed, as for IDEA, SEED, SM4 and ChaCha20, or where
 * its name states one, as for RC2-40, RC2-64 and RC4-40, although OpenSSL lets a program change the
 * key length of those. RC2, RC4, RC5, Blowfish and CAST5 take a key of variable length, which
 * {@code EVP_CIPHER_CTX_set_key_length} sets, so they have none. A CFB or OFB mode records its
 * feedback width where it is not the block of the cipher, such as {@code CFB8}.
 *
 * <p>Not mapped: {@code NULL} ({@code EVP_enc_null}), which encrypts nothing; the inverse key wrap
 * ciphers, such as {@code AES-128-WRAP-INV}; and the encrypt-then-MAC stitched ciphers of 3.5, such
 * as {@code AES-128-CBC-HMAC-SHA1-ETM}, which {@link StitchedCipher}, MAC-then-encrypt, does not
 * describe.
 */
public final class OpenSslCipherMapper implements IMapper {

    private static final Map<String, Function<DetectionLocation, Algorithm>> CIPHERS = ciphers();

    /** The functions that return a cipher, with the name of the cipher each returns. */
    private static final Map<String, String> FUNCTIONS = cipherFunctions();

    /**
     * The names, in upper case, of the ciphers of the built-in table, which {@code
     * EVP_get_cipherbyname} returns: the ciphers a function returns, by any of their names.
     */
    private static final Set<String> BUILT_IN = builtInCiphers();

    @Nonnull
    @Override
    public Optional<INode> parse(
            @Nullable final String str, @Nonnull DetectionLocation detectionLocation) {
        return cipher(str, detectionLocation).map(INode.class::cast);
    }

    /**
     * Maps a name {@code EVP_get_cipherbyname} accepts: one {@link #parse} maps, of a cipher a
     * function returns. A cipher only a provider implements maps to nothing, as {@code
     * EVP_get_cipherbyname} returns NULL for it.
     */
    @Nonnull
    public Optional<INode> parseByName(
            @Nullable final String name, @Nonnull DetectionLocation detectionLocation) {
        if (name == null || !BUILT_IN.contains(name.toUpperCase(Locale.ROOT))) {
            return Optional.empty();
        }
        return cipher(name, detectionLocation).map(INode.class::cast);
    }

    /**
     * Maps a function that returns a cipher, e.g. {@code EVP_aes_256_gcm}, as the name of the
     * cipher it returns. A function OpenSSL does not have maps to nothing.
     */
    @Nonnull
    public Optional<INode> parseFunction(
            @Nullable final String function, @Nonnull DetectionLocation detectionLocation) {
        if (function == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(FUNCTIONS.get(function))
                .flatMap(name -> cipher(name, detectionLocation))
                .map(INode.class::cast);
    }

    /** The functions that return a cipher, {@link #parseFunction} maps. */
    @Nonnull
    public static Set<String> functions() {
        return FUNCTIONS.keySet();
    }

    /** The name of the cipher a function returns, e.g. {@code AES-256-GCM}. */
    @Nonnull
    public static Optional<String> nameOfFunction(@Nonnull String function) {
        return Optional.ofNullable(FUNCTIONS.get(function));
    }

    @Nonnull
    private static Optional<Algorithm> cipher(
            @Nullable String name, @Nonnull DetectionLocation detectionLocation) {
        if (name == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(CIPHERS.get(name.toUpperCase(Locale.ROOT)))
                .map(cipher -> cipher.apply(detectionLocation));
    }

    @Nonnull
    private static Set<String> builtInCiphers() {
        final Set<Function<DetectionLocation, Algorithm>> builtIn =
                Collections.newSetFromMap(new IdentityHashMap<>());
        for (String name : FUNCTIONS.values()) {
            builtIn.add(CIPHERS.get(name.toUpperCase(Locale.ROOT)));
        }
        final Set<String> names = new HashSet<>();
        CIPHERS.forEach((name, cipher) -> {
            if (builtIn.contains(cipher)) {
                names.add(name);
            }
        });
        return Collections.unmodifiableSet(names);
    }

    @Nonnull
    private static Map<String, Function<DetectionLocation, Algorithm>> ciphers() {
        final Table table = new Table();

        for (int bits : new int[] {128, 192, 256}) {
            final int keyLength = bits;
            // AES, from the default provider
            table.add(l -> new AES(keyLength, new ECB(l), l), "AES-" + bits + "-ECB");
            table.add(l -> new AES(keyLength, new CBC(l), l), "AES-" + bits + "-CBC", "AES" + bits);
            table.add(l -> new AES(keyLength, new CTS(l), l), "AES-" + bits + "-CBC-CTS");
            table.add(l -> new AES(keyLength, new OFB(l), l), "AES-" + bits + "-OFB");
            table.add(l -> new AES(keyLength, new CFB(l), l), "AES-" + bits + "-CFB");
            table.add(l -> new AES(keyLength, new CFB(1, l), l), "AES-" + bits + "-CFB1");
            table.add(l -> new AES(keyLength, new CFB(8, l), l), "AES-" + bits + "-CFB8");
            table.add(l -> new AES(keyLength, new CTR(l), l), "AES-" + bits + "-CTR");
            table.add(l -> new AES(keyLength, new OCB(l), l), "AES-" + bits + "-OCB");
            table.add(l -> new AES(keyLength, new SIV(l), l), "AES-" + bits + "-SIV");
            table.add(l -> new AES(keyLength, new GCMSIV(l), l), "AES-" + bits + "-GCM-SIV");
            table.add(
                    l -> new AES(keyLength, new GCM(l), l),
                    "AES-" + bits + "-GCM",
                    "id-aes" + bits + "-GCM");
            table.add(
                    l -> new AES(keyLength, new CCM(l), l),
                    "AES-" + bits + "-CCM",
                    "id-aes" + bits + "-CCM");
            table.add(
                    l -> new AES(keyLength, new KW(l), l),
                    "AES-" + bits + "-WRAP",
                    "id-aes" + bits + "-wrap",
                    "AES" + bits + "-WRAP");
            table.add(
                    l -> new AES(keyLength, new KWP(l), l),
                    "AES-" + bits + "-WRAP-PAD",
                    "id-aes" + bits + "-wrap-pad",
                    "AES" + bits + "-WRAP-PAD");

            // ARIA and Camellia, which share the modes of AES they have
            table.add(l -> new Aria(keyLength, new ECB(l), l), "ARIA-" + bits + "-ECB");
            table.add(
                    l -> new Aria(keyLength, new CBC(l), l),
                    "ARIA-" + bits + "-CBC",
                    "ARIA" + bits);
            table.add(l -> new Aria(keyLength, new OFB(l), l), "ARIA-" + bits + "-OFB");
            table.add(l -> new Aria(keyLength, new CFB(l), l), "ARIA-" + bits + "-CFB");
            table.add(l -> new Aria(keyLength, new CFB(1, l), l), "ARIA-" + bits + "-CFB1");
            table.add(l -> new Aria(keyLength, new CFB(8, l), l), "ARIA-" + bits + "-CFB8");
            table.add(l -> new Aria(keyLength, new CTR(l), l), "ARIA-" + bits + "-CTR");
            table.add(l -> new Aria(keyLength, new GCM(l), l), "ARIA-" + bits + "-GCM");
            table.add(l -> new Aria(keyLength, new CCM(l), l), "ARIA-" + bits + "-CCM");

            table.add(l -> new Camellia(keyLength, new ECB(l), l), "CAMELLIA-" + bits + "-ECB");
            table.add(
                    l -> new Camellia(keyLength, new CBC(l), l),
                    "CAMELLIA-" + bits + "-CBC",
                    "CAMELLIA" + bits);
            table.add(l -> new Camellia(keyLength, new CTS(l), l), "CAMELLIA-" + bits + "-CBC-CTS");
            table.add(l -> new Camellia(keyLength, new OFB(l), l), "CAMELLIA-" + bits + "-OFB");
            table.add(l -> new Camellia(keyLength, new CFB(l), l), "CAMELLIA-" + bits + "-CFB");
            table.add(l -> new Camellia(keyLength, new CFB(1, l), l), "CAMELLIA-" + bits + "-CFB1");
            table.add(l -> new Camellia(keyLength, new CFB(8, l), l), "CAMELLIA-" + bits + "-CFB8");
            table.add(l -> new Camellia(keyLength, new CTR(l), l), "CAMELLIA-" + bits + "-CTR");
        }
        table.add(l -> new AES(128, new XTS(l), l), "AES-128-XTS");
        table.add(l -> new AES(256, new XTS(l), l), "AES-256-XTS");

        // The stitched ciphers of TLS: AES-CBC with the HMAC computed in the same pass, which only
        // 128 and 256 bits have.
        for (int bits : new int[] {128, 256}) {
            final int keyLength = bits;
            table.add(
                    l ->
                            new StitchedCipher(
                                    new AES(keyLength, new CBC(l), l), new HMAC(new SHA(l))),
                    "AES-" + bits + "-CBC-HMAC-SHA1");
            table.add(
                    l ->
                            new StitchedCipher(
                                    new AES(keyLength, new CBC(l), l), new HMAC(new SHA2(256, l))),
                    "AES-" + bits + "-CBC-HMAC-SHA256");
        }
        table.add(l -> new StitchedCipher(new RC4(l), new HMAC(new MD5(l))), "RC4-HMAC-MD5");

        // DES and Triple DES. A Triple DES cipher names its key length, which is what tells two-key
        // (ede, 112 bits) from three-key (ede3, 168 bits) Triple DES.
        table.add(l -> new DES(new ECB(l), l), "DES-ECB");
        table.add(l -> new DES(new CBC(l), l), "DES-CBC", "DES");
        table.add(l -> new DES(new OFB(l), l), "DES-OFB");
        table.add(l -> new DES(new CFB(l), l), "DES-CFB");
        table.add(l -> new DES(new CFB(1, l), l), "DES-CFB1");
        table.add(l -> new DES(new CFB(8, l), l), "DES-CFB8");
        table.add(l -> new DESX(new CBC(l), l), "DESX-CBC", "DESX");
        table.add(l -> new TripleDES(112, new ECB(l), l), "DES-EDE-ECB", "DES-EDE");
        table.add(l -> new TripleDES(112, new CBC(l), l), "DES-EDE-CBC");
        table.add(l -> new TripleDES(112, new OFB(l), l), "DES-EDE-OFB");
        table.add(l -> new TripleDES(112, new CFB(l), l), "DES-EDE-CFB");
        table.add(l -> new TripleDES(168, new ECB(l), l), "DES-EDE3-ECB", "DES-EDE3");
        table.add(l -> new TripleDES(168, new CBC(l), l), "DES-EDE3-CBC", "DES3");
        table.add(l -> new TripleDES(168, new OFB(l), l), "DES-EDE3-OFB");
        table.add(l -> new TripleDES(168, new CFB(l), l), "DES-EDE3-CFB");
        table.add(l -> new TripleDES(168, new CFB(1, l), l), "DES-EDE3-CFB1");
        table.add(l -> new TripleDES(168, new CFB(8, l), l), "DES-EDE3-CFB8");
        table.add(
                l -> new TripleDES(KeyWrap.class, new TripleDES(168, new KW(l), l)),
                "DES3-WRAP",
                "id-smime-alg-CMS3DESwrap");

        // SM4 and SEED, with a 128-bit key, which the model of SEED states itself
        table.add(l -> sm4(new ECB(l), l), "SM4-ECB");
        table.add(l -> sm4(new CBC(l), l), "SM4-CBC", "SM4");
        table.add(l -> sm4(new CTR(l), l), "SM4-CTR");
        table.add(l -> sm4(new OFB(l), l), "SM4-OFB", "SM4-OFB128");
        table.add(l -> sm4(new CFB(l), l), "SM4-CFB", "SM4-CFB128");
        table.add(l -> sm4(new GCM(l), l), "SM4-GCM");
        table.add(l -> sm4(new CCM(l), l), "SM4-CCM");
        table.add(l -> sm4(new XTS(l), l), "SM4-XTS");
        table.add(l -> new SEED(new ECB(l), l), "SEED-ECB");
        table.add(l -> new SEED(new CBC(l), l), "SEED-CBC", "SEED");
        table.add(l -> new SEED(new OFB(l), l), "SEED-OFB", "SEED-OFB128");
        table.add(l -> new SEED(new CFB(l), l), "SEED-CFB", "SEED-CFB128");

        // ChaCha20, whose key is always 256 bits
        table.add(l -> new ChaCha20(256, l), "ChaCha20");
        table.add(l -> withKeyLength(new ChaCha20Poly1305(l), 256, l), "ChaCha20-Poly1305");

        // The ciphers of the legacy provider. IDEA has a 128-bit key; the others take a key of
        // variable length, of which RC2-40, RC2-64 and RC4-40 name one.
        table.add(l -> idea(new ECB(l), l), "IDEA-ECB");
        table.add(l -> idea(new CBC(l), l), "IDEA-CBC", "IDEA");
        table.add(l -> idea(new OFB(l), l), "IDEA-OFB", "IDEA-OFB64");
        table.add(l -> idea(new CFB(l), l), "IDEA-CFB", "IDEA-CFB64");
        table.add(l -> withMode(new Blowfish(l), new ECB(l)), "BF-ECB");
        table.add(l -> withMode(new Blowfish(l), new CBC(l)), "BF-CBC", "BF", "BLOWFISH");
        table.add(l -> withMode(new Blowfish(l), new OFB(l)), "BF-OFB");
        table.add(l -> withMode(new Blowfish(l), new CFB(l)), "BF-CFB");
        table.add(l -> withMode(new CAST128(l), new ECB(l)), "CAST5-ECB");
        table.add(l -> withMode(new CAST128(l), new CBC(l)), "CAST5-CBC", "CAST-CBC", "CAST");
        table.add(l -> withMode(new CAST128(l), new OFB(l)), "CAST5-OFB");
        table.add(l -> withMode(new CAST128(l), new CFB(l)), "CAST5-CFB");
        table.add(l -> withMode(new RC2(l), new ECB(l)), "RC2-ECB");
        table.add(l -> withMode(new RC2(l), new CBC(l)), "RC2-CBC", "RC2", "RC2-128");
        table.add(l -> new RC2(40, new CBC(l), l), "RC2-40-CBC", "RC2-40");
        table.add(l -> new RC2(64, new CBC(l), l), "RC2-64-CBC", "RC2-64");
        table.add(l -> withMode(new RC2(l), new OFB(l)), "RC2-OFB");
        table.add(l -> withMode(new RC2(l), new CFB(l)), "RC2-CFB");
        table.add(RC4::new, "RC4");
        table.add(l -> new RC4(40, l), "RC4-40");
        table.add(l -> withMode(new RC5(l), new ECB(l)), "RC5-ECB");
        table.add(l -> withMode(new RC5(l), new CBC(l)), "RC5-CBC", "RC5");
        table.add(l -> withMode(new RC5(l), new OFB(l)), "RC5-OFB");
        table.add(l -> withMode(new RC5(l), new CFB(l)), "RC5-CFB");
        return table.ciphers();
    }

    @Nonnull
    private static Map<String, String> cipherFunctions() {
        final Map<String, String> map = new LinkedHashMap<>();
        for (int bits : new int[] {128, 192, 256}) {
            for (String family : new String[] {"aes", "aria", "camellia"}) {
                final String prefix = "EVP_" + family + "_" + bits + "_";
                final String name = family.toUpperCase(Locale.ROOT) + "-" + bits + "-";
                for (String mode : new String[] {"ecb", "cbc", "ofb", "cfb1", "cfb8", "ctr"}) {
                    map.put(prefix + mode, name + mode.toUpperCase(Locale.ROOT));
                }
                map.put(prefix + "cfb128", name + "CFB");
            }
            for (String family : new String[] {"aes", "aria"}) {
                final String prefix = "EVP_" + family + "_" + bits + "_";
                final String name = family.toUpperCase(Locale.ROOT) + "-" + bits + "-";
                map.put(prefix + "gcm", name + "GCM");
                map.put(prefix + "ccm", name + "CCM");
            }
            map.put("EVP_aes_" + bits + "_ocb", "AES-" + bits + "-OCB");
            map.put("EVP_aes_" + bits + "_wrap", "AES-" + bits + "-WRAP");
            map.put("EVP_aes_" + bits + "_wrap_pad", "AES-" + bits + "-WRAP-PAD");
        }
        map.put("EVP_aes_128_xts", "AES-128-XTS");
        map.put("EVP_aes_256_xts", "AES-256-XTS");
        for (int bits : new int[] {128, 256}) {
            map.put("EVP_aes_" + bits + "_cbc_hmac_sha1", "AES-" + bits + "-CBC-HMAC-SHA1");
            map.put("EVP_aes_" + bits + "_cbc_hmac_sha256", "AES-" + bits + "-CBC-HMAC-SHA256");
        }

        map.put("EVP_des_ecb", "DES-ECB");
        map.put("EVP_des_cbc", "DES-CBC");
        map.put("EVP_des_ofb", "DES-OFB");
        map.put("EVP_des_cfb64", "DES-CFB");
        map.put("EVP_des_cfb1", "DES-CFB1");
        map.put("EVP_des_cfb8", "DES-CFB8");
        map.put("EVP_desx_cbc", "DESX-CBC");
        map.put("EVP_des_ede", "DES-EDE");
        map.put("EVP_des_ede_ecb", "DES-EDE-ECB");
        map.put("EVP_des_ede_cbc", "DES-EDE-CBC");
        map.put("EVP_des_ede_ofb", "DES-EDE-OFB");
        map.put("EVP_des_ede_cfb64", "DES-EDE-CFB");
        map.put("EVP_des_ede3", "DES-EDE3");
        map.put("EVP_des_ede3_ecb", "DES-EDE3-ECB");
        map.put("EVP_des_ede3_cbc", "DES-EDE3-CBC");
        map.put("EVP_des_ede3_ofb", "DES-EDE3-OFB");
        map.put("EVP_des_ede3_cfb64", "DES-EDE3-CFB");
        map.put("EVP_des_ede3_cfb1", "DES-EDE3-CFB1");
        map.put("EVP_des_ede3_cfb8", "DES-EDE3-CFB8");
        map.put("EVP_des_ede3_wrap", "DES3-WRAP");

        for (String family : new String[] {"sm4", "seed"}) {
            final String name = family.toUpperCase(Locale.ROOT) + "-";
            map.put("EVP_" + family + "_ecb", name + "ECB");
            map.put("EVP_" + family + "_cbc", name + "CBC");
            map.put("EVP_" + family + "_ofb", name + "OFB");
            map.put("EVP_" + family + "_cfb128", name + "CFB");
        }
        map.put("EVP_sm4_ctr", "SM4-CTR");

        map.put("EVP_chacha20", "ChaCha20");
        map.put("EVP_chacha20_poly1305", "ChaCha20-Poly1305");

        for (String[] family :
                new String[][] {
                    {"idea", "IDEA"},
                    {"bf", "BF"},
                    {"cast5", "CAST5"},
                    {"rc2", "RC2"},
                    {"rc5_32_12_16", "RC5"}
                }) {
            final String prefix = "EVP_" + family[0] + "_";
            map.put(prefix + "ecb", family[1] + "-ECB");
            map.put(prefix + "cbc", family[1] + "-CBC");
            map.put(prefix + "ofb", family[1] + "-OFB");
            map.put(prefix + "cfb64", family[1] + "-CFB");
        }
        map.put("EVP_rc2_40_cbc", "RC2-40-CBC");
        map.put("EVP_rc2_64_cbc", "RC2-64-CBC");
        map.put("EVP_rc4", "RC4");
        map.put("EVP_rc4_40", "RC4-40");
        map.put("EVP_rc4_hmac_md5", "RC4-HMAC-MD5");
        for (Map.Entry<String, String> function : map.entrySet()) {
            if (!CIPHERS.containsKey(function.getValue().toUpperCase(Locale.ROOT))) {
                throw new IllegalStateException(
                        function.getKey() + " returns no known cipher: " + function.getValue());
            }
        }
        return Collections.unmodifiableMap(map);
    }

    @Nonnull
    private static Algorithm withMode(@Nonnull Algorithm cipher, @Nonnull Mode mode) {
        cipher.put(mode);
        return cipher;
    }

    @Nonnull
    private static Algorithm withKeyLength(
            @Nonnull Algorithm cipher, int keyLength, @Nonnull DetectionLocation location) {
        cipher.put(new KeyLength(keyLength, location));
        return cipher;
    }

    @Nonnull
    private static Algorithm sm4(@Nonnull Mode mode, @Nonnull DetectionLocation location) {
        return withKeyLength(new SM4(mode, location), 128, location);
    }

    @Nonnull
    private static Algorithm idea(@Nonnull Mode mode, @Nonnull DetectionLocation location) {
        return withKeyLength(new IDEA(mode, location), 128, location);
    }

    /** The names of the ciphers, compared without case, each with a new model per lookup. */
    private static final class Table {
        private final Map<String, Function<DetectionLocation, Algorithm>> ciphers =
                new LinkedHashMap<>();

        void add(@Nonnull Function<DetectionLocation, Algorithm> cipher, @Nonnull String... names) {
            for (String name : names) {
                final String key = name.toUpperCase(Locale.ROOT);
                if (ciphers.putIfAbsent(key, cipher) != null) {
                    throw new IllegalStateException("Cipher name listed twice: " + name);
                }
            }
        }

        @Nonnull
        Map<String, Function<DetectionLocation, Algorithm>> ciphers() {
            return Collections.unmodifiableMap(ciphers);
        }
    }
}
