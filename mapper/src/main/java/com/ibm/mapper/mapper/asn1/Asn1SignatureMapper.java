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
package com.ibm.mapper.mapper.asn1;

import com.ibm.mapper.mapper.asn1.Asn1DigestMapper.Digest;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SM2;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.HashMap;
import java.util.Map;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Signature AlgorithmIdentifiers from X.509 certificates and CMS SignerInfo. */
public final class Asn1SignatureMapper implements Asn1Mapper<Algorithm> {
    private static final Asn1DigestMapper DIGESTS = new Asn1DigestMapper();
    private static final Map<String, Function<DetectionLocation, Algorithm>> PARAMETER_SETS =
            parameterSets();

    @Override
    @Nonnull
    public Mapping<Algorithm> map(@Nullable String oid, @Nonnull DetectionLocation location) {
        return map(oid, null, location);
    }

    /**
     * For RSASSA-PSS supply the decoded hashAlgorithm OID, including the RFC 4055 default SHA-1
     * when a valid parameter sequence omits that field. Pass null for absent or unreadable
     * parameters. Neither the mask generation hash nor a CMS content digest supplies this value.
     */
    @Nonnull
    public Mapping<Algorithm> map(
            @Nullable String oid,
            @Nullable String pssHashOid,
            @Nonnull DetectionLocation location) {
        // Only combined signature identifiers fix a digest independently of the parameters.
        Algorithm signature =
                switch (oid) {
                    case "1.2.840.113549.1.1.2" -> rsa(Digest.MD2, location);
                    case "1.2.840.113549.1.1.3" -> rsa(Digest.MD4, location);
                    case "1.2.840.113549.1.1.4" -> rsa(Digest.MD5, location);
                    case "1.2.840.113549.1.1.5" -> rsa(Digest.SHA1, location);
                    case "1.2.840.113549.1.1.11" -> rsa(Digest.SHA256, location);
                    case "1.2.840.113549.1.1.12" -> rsa(Digest.SHA384, location);
                    case "1.2.840.113549.1.1.13" -> rsa(Digest.SHA512, location);
                    case "1.2.840.113549.1.1.14" -> rsa(Digest.SHA224, location);
                    case "1.2.840.113549.1.1.15" -> rsa(Digest.SHA512_224, location);
                    case "1.2.840.113549.1.1.16" -> rsa(Digest.SHA512_256, location);
                    case "1.3.36.3.3.1.2" -> rsa(Digest.RIPEMD160, location);
                    case "1.2.840.10040.4.3" -> dsa(Digest.SHA1, location);
                    case "1.2.840.10045.4.1" -> ecdsa(Digest.SHA1, location);
                    case "1.2.840.10045.4.3.1" -> ecdsa(Digest.SHA224, location);
                    case "1.2.840.10045.4.3.2" -> ecdsa(Digest.SHA256, location);
                    case "1.2.840.10045.4.3.3" -> ecdsa(Digest.SHA384, location);
                    case "1.2.840.10045.4.3.4" -> ecdsa(Digest.SHA512, location);
                    case "2.16.840.1.101.3.4.3.1" -> dsa(Digest.SHA224, location);
                    case "2.16.840.1.101.3.4.3.2" -> dsa(Digest.SHA256, location);
                    case "2.16.840.1.101.3.4.3.3" -> dsa(Digest.SHA384, location);
                    case "2.16.840.1.101.3.4.3.4" -> dsa(Digest.SHA512, location);
                    case "2.16.840.1.101.3.4.3.5" -> dsa(Digest.SHA3_224, location);
                    case "2.16.840.1.101.3.4.3.6" -> dsa(Digest.SHA3_256, location);
                    case "2.16.840.1.101.3.4.3.7" -> dsa(Digest.SHA3_384, location);
                    case "2.16.840.1.101.3.4.3.8" -> dsa(Digest.SHA3_512, location);
                    case "2.16.840.1.101.3.4.3.9" -> ecdsa(Digest.SHA3_224, location);
                    case "2.16.840.1.101.3.4.3.10" -> ecdsa(Digest.SHA3_256, location);
                    case "2.16.840.1.101.3.4.3.11" -> ecdsa(Digest.SHA3_384, location);
                    case "2.16.840.1.101.3.4.3.12" -> ecdsa(Digest.SHA3_512, location);
                    case "2.16.840.1.101.3.4.3.13" -> rsa(Digest.SHA3_224, location);
                    case "2.16.840.1.101.3.4.3.14" -> rsa(Digest.SHA3_256, location);
                    case "2.16.840.1.101.3.4.3.15" -> rsa(Digest.SHA3_384, location);
                    case "2.16.840.1.101.3.4.3.16" -> rsa(Digest.SHA3_512, location);
                    case "1.2.156.10197.1.501" -> withDigest(new SM2(location), Digest.SM3);
                    case null -> null;
                    default -> sharedAlgorithm(oid, pssHashOid, location);
                };
        return Mapping.of(oid, pssHashOid, signature);
    }

    /** CMS also permits rsaEncryption as a signature identifier without a hash (RFC 3370 §3.2). */
    @Nonnull
    public Mapping<Algorithm> mapCms(
            @Nullable String oid,
            @Nullable String pssHashOid,
            @Nonnull DetectionLocation location) {
        return RSA.OID.equals(oid)
                ? Mapping.of(oid, pssHashOid, new RSA(Signature.class, location))
                : map(oid, pssHashOid, location);
    }

    /** Identifiers that can also occur in a key's AlgorithmIdentifier. */
    @Nullable static Algorithm sharedAlgorithm(
            @Nonnull String oid, @Nullable String pssHashOid, @Nonnull DetectionLocation location) {
        return switch (oid) {
            case RSAssaPSS.OID ->
                    new RSAssaPSS(
                            location,
                            DIGESTS.parse(pssHashOid, location)
                                    .map(MessageDigest.class::cast)
                                    .orElse(null));
            case "1.3.101.112" -> new Ed25519(location);
            case "1.3.101.113" -> new Ed448(location);
            default -> {
                var factory = PARAMETER_SETS.get(oid);
                yield factory == null ? null : factory.apply(location);
            }
        };
    }

    @Nonnull
    private static Map<String, Function<DetectionLocation, Algorithm>> parameterSets() {
        // Match only the OIDs assigned to a FIPS 204 parameter set.
        Map<String, Function<DetectionLocation, Algorithm>> sets = new HashMap<>();
        for (var set : MLDSA.ParameterSet.values()) {
            sets.put(set.oid(), location -> new MLDSA(set.identifier(), location));
            sets.put(
                    set.hashOid(),
                    location -> new HashMLDSA(set.identifier(), new SHA2(512, location)));
        }

        // FIPS 205 pre-hash identifiers also select the digest paired with the set.
        for (var set : SPHINCSPlus.ParameterSet.values()) {
            sets.put(set.oid(), location -> new SPHINCSPlus(set, location));
            sets.put(
                    set.hashOid(),
                    location -> new HashSLHDSA(set, set.preHash(location, NodeOrigin.DETECTED)));
        }
        return Map.copyOf(sets);
    }

    @Nonnull
    private static Algorithm rsa(@Nonnull Digest digest, @Nonnull DetectionLocation location) {
        return withDigest(new RSA(Signature.class, location), digest);
    }

    @Nonnull
    private static Algorithm dsa(@Nonnull Digest digest, @Nonnull DetectionLocation location) {
        return withDigest(new DSA(location), digest);
    }

    @Nonnull
    private static Algorithm ecdsa(@Nonnull Digest digest, @Nonnull DetectionLocation location) {
        return withDigest(new ECDSA(location), digest);
    }

    @Nonnull
    private static Algorithm withDigest(@Nonnull Algorithm signature, @Nonnull Digest digest) {
        signature.put(digest.create(signature.getDetectionContext()));
        return signature;
    }
}
