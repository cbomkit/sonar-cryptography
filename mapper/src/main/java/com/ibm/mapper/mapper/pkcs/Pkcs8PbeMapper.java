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

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.mapper.jca.JcaMessageDigestMapper;
import com.ibm.mapper.mapper.jca.JcaPasswordBasedEncryptionMapper;
import com.ibm.mapper.mapper.openssl.OpenSslCipherMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Cipher;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.algorithms.HMAC;
import com.ibm.mapper.model.algorithms.PBES2;
import com.ibm.mapper.model.algorithms.PBKDF2;
import com.ibm.mapper.model.algorithms.PKCS12PBE;
import com.ibm.mapper.model.algorithms.RC2;
import com.ibm.mapper.model.algorithms.RC4;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.Scrypt;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps the dotted-decimal OIDs from a PKCS#8 {@code EncryptedPrivateKeyInfo} to the algorithm
 * protecting the key. Each identifier is recorded on the node it names. An unknown identifier or
 * missing required parameter gives no result.
 */
public final class Pkcs8PbeMapper implements IMapper {
    private static final String PBKDF2_OID = "1.2.840.113549.1.5.12";
    private static final String SCRYPT_OID = "1.3.6.1.4.1.11591.4.11";
    private static final String HMAC_SHA1_OID = "1.2.840.113549.2.7";

    private static final JcaPasswordBasedEncryptionMapper PBES1_SCHEMES =
            new JcaPasswordBasedEncryptionMapper();
    private static final JcaMessageDigestMapper DIGESTS = new JcaMessageDigestMapper();
    private static final OpenSslCipherMapper CIPHERS = new OpenSslCipherMapper();

    // RFC 8018, Appendix A.3. The scheme OID selects both the digest and cipher.
    private static final Map<String, String> PBES1_NAMES =
            Map.of(
                    "1.2.840.113549.1.5.1", "PBEWithMD2AndDES",
                    "1.2.840.113549.1.5.3", "PBEWithMD5AndDES",
                    "1.2.840.113549.1.5.4", "PBEWithMD2AndRC2",
                    "1.2.840.113549.1.5.6", "PBEWithMD5AndRC2",
                    "1.2.840.113549.1.5.10", "PBEWithSHA1AndDES",
                    "1.2.840.113549.1.5.11", "PBEWithSHA1AndRC2");

    // The HMAC PRFs of RFC 8018, Appendix A.2, and the NIST HMAC-SHA3 identifiers.
    private static final Map<String, String> PRF_DIGESTS =
            Map.ofEntries(
                    Map.entry(HMAC_SHA1_OID, "SHA-1"),
                    Map.entry("1.2.840.113549.2.8", "SHA-224"),
                    Map.entry("1.2.840.113549.2.9", "SHA-256"),
                    Map.entry("1.2.840.113549.2.10", "SHA-384"),
                    Map.entry("1.2.840.113549.2.11", "SHA-512"),
                    Map.entry("1.2.840.113549.2.12", "SHA-512/224"),
                    Map.entry("1.2.840.113549.2.13", "SHA-512/256"),
                    Map.entry("2.16.840.1.101.3.4.2.13", "SHA3-224"),
                    Map.entry("2.16.840.1.101.3.4.2.14", "SHA3-256"),
                    Map.entry("2.16.840.1.101.3.4.2.15", "SHA3-384"),
                    Map.entry("2.16.840.1.101.3.4.2.16", "SHA3-512"));

    // RFC 8018, Appendix B.2, and AES-GCM. RC2 and RC5 do not fix a key length here.
    private static final Map<String, String> PBES2_CIPHERS =
            Map.of(
                    "2.16.840.1.101.3.4.1.2", "AES-128-CBC",
                    "2.16.840.1.101.3.4.1.22", "AES-192-CBC",
                    "2.16.840.1.101.3.4.1.42", "AES-256-CBC",
                    "2.16.840.1.101.3.4.1.6", "AES-128-GCM",
                    "2.16.840.1.101.3.4.1.26", "AES-192-GCM",
                    "2.16.840.1.101.3.4.1.46", "AES-256-GCM",
                    "1.3.14.3.2.7", "DES-CBC",
                    "1.2.840.113549.3.7", "DES-EDE3-CBC",
                    "1.2.840.113549.3.2", "RC2-CBC",
                    "1.2.840.113549.3.9", "RC5-CBC");

    /** Maps a PBES1 or PKCS#12 scheme, fully identified by its OID alone. */
    @Override
    @Nonnull
    public Optional<Algorithm> parse(
            @Nullable String schemeOid, @Nonnull DetectionLocation location) {
        if (schemeOid == null) {
            return Optional.empty();
        }
        final String jcaName = PBES1_NAMES.get(schemeOid);
        if (jcaName != null) {
            return PBES1_SCHEMES
                    .parse(jcaName, location)
                    .map(Algorithm.class::cast)
                    .map(scheme -> withOid(scheme, schemeOid));
        }

        // RFC 7292, Appendix C. All six schemes use SHA-1 and fix the key length.
        final Cipher cipher =
                switch (schemeOid) {
                    case "1.2.840.113549.1.12.1.1" -> new RC4(128, location);
                    case "1.2.840.113549.1.12.1.2" -> new RC4(40, location);
                    case "1.2.840.113549.1.12.1.3" ->
                            new TripleDES(168, new CBC(location), location);
                    case "1.2.840.113549.1.12.1.4" ->
                            new TripleDES(112, new CBC(location), location);
                    case "1.2.840.113549.1.12.1.5" -> new RC2(128, new CBC(location), location);
                    case "1.2.840.113549.1.12.1.6" -> new RC2(40, new CBC(location), location);
                    default -> null;
                };
        if (cipher == null) {
            return Optional.empty();
        }
        return Optional.of(withOid(new PKCS12PBE(new SHA(location), cipher), schemeOid));
    }

    /**
     * PBES2 requires both a KDF and a cipher. Only PBKDF2 takes a PRF; pass {@code null} for the
     * RFC 8018 default, HMAC-SHA-1. For PBES1 and PKCS#12 pass only the scheme OID and leave the
     * other OIDs {@code null}.
     */
    @Nonnull
    public Optional<Algorithm> parse(
            @Nullable String schemeOid,
            @Nullable String kdfOid,
            @Nullable String prfOid,
            @Nullable String cipherOid,
            @Nonnull DetectionLocation location) {
        if (kdfOid == null && prfOid == null && cipherOid == null) {
            return parse(schemeOid, location);
        }
        if (!PBES2.OID.equals(schemeOid) || kdfOid == null || cipherOid == null) {
            return Optional.empty();
        }
        final Optional<INode> cipher = CIPHERS.parse(PBES2_CIPHERS.get(cipherOid), location);
        final Optional<Algorithm> kdf = kdf(kdfOid, prfOid, location);
        if (cipher.isEmpty() || kdf.isEmpty()) {
            return Optional.empty();
        }
        final PBES2 scheme = new PBES2(location);
        scheme.put(withOid(kdf.get(), kdfOid));
        cipher.get().put(new Oid(cipherOid, location));
        scheme.put(cipher.get());
        return Optional.of(scheme);
    }

    @Nonnull
    private static Optional<Algorithm> kdf(
            @Nonnull String kdfOid, @Nullable String prfOid, @Nonnull DetectionLocation location) {
        if (SCRYPT_OID.equals(kdfOid) && prfOid == null) {
            return Optional.of(new Scrypt(location));
        }
        if (!PBKDF2_OID.equals(kdfOid)) {
            return Optional.empty();
        }
        final String oid = prfOid == null ? HMAC_SHA1_OID : prfOid;
        return DIGESTS.parse(PRF_DIGESTS.get(oid), location)
                .map(digest -> new PBKDF2(withOid(new HMAC(digest), oid)));
    }

    @Nonnull
    private static <T extends Algorithm> T withOid(@Nonnull T algorithm, @Nonnull String oid) {
        algorithm.put(new Oid(oid, algorithm.getDetectionContext()));
        return algorithm;
    }
}
