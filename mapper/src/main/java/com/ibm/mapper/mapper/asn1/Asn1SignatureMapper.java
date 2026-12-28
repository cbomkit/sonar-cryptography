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

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.MaskGenerationFunction;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.MGF1;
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
     * Attach the result of {@link #mapMaskGenAlgorithm} and the salt length in bits to the PSS node
     * when known.
     */
    @Nonnull
    public Mapping<Algorithm> map(
            @Nullable String oid,
            @Nullable String pssHashOid,
            @Nonnull DetectionLocation location) {
        // Each combined signature OID selects a scheme and its digest OID.
        Algorithm signature =
                switch (oid) {
                    case "1.2.840.113549.1.1.2" -> rsa("1.2.840.113549.2.2", location);
                    case "1.2.840.113549.1.1.3" -> rsa("1.2.840.113549.2.4", location);
                    case "1.2.840.113549.1.1.4" -> rsa("1.2.840.113549.2.5", location);
                    case "1.2.840.113549.1.1.5" -> rsa("1.3.14.3.2.26", location);
                    case "1.2.840.113549.1.1.11" -> rsa("2.16.840.1.101.3.4.2.1", location);
                    case "1.2.840.113549.1.1.12" -> rsa("2.16.840.1.101.3.4.2.2", location);
                    case "1.2.840.113549.1.1.13" -> rsa("2.16.840.1.101.3.4.2.3", location);
                    case "1.2.840.113549.1.1.14" -> rsa("2.16.840.1.101.3.4.2.4", location);
                    case "1.2.840.113549.1.1.15" -> rsa("2.16.840.1.101.3.4.2.5", location);
                    case "1.2.840.113549.1.1.16" -> rsa("2.16.840.1.101.3.4.2.6", location);
                    case "1.3.36.3.3.1.2" -> rsa("1.3.36.3.2.1", location);
                    case "1.2.840.10040.4.3" -> dsa("1.3.14.3.2.26", location);
                    case "1.2.840.10045.4.1" -> ecdsa("1.3.14.3.2.26", location);
                    case "1.2.840.10045.4.3.1" -> ecdsa("2.16.840.1.101.3.4.2.4", location);
                    case "1.2.840.10045.4.3.2" -> ecdsa("2.16.840.1.101.3.4.2.1", location);
                    case "1.2.840.10045.4.3.3" -> ecdsa("2.16.840.1.101.3.4.2.2", location);
                    case "1.2.840.10045.4.3.4" -> ecdsa("2.16.840.1.101.3.4.2.3", location);
                    case "2.16.840.1.101.3.4.3.1" -> dsa("2.16.840.1.101.3.4.2.4", location);
                    case "2.16.840.1.101.3.4.3.2" -> dsa("2.16.840.1.101.3.4.2.1", location);
                    case "2.16.840.1.101.3.4.3.3" -> dsa("2.16.840.1.101.3.4.2.2", location);
                    case "2.16.840.1.101.3.4.3.4" -> dsa("2.16.840.1.101.3.4.2.3", location);
                    case "2.16.840.1.101.3.4.3.5" -> dsa("2.16.840.1.101.3.4.2.7", location);
                    case "2.16.840.1.101.3.4.3.6" -> dsa("2.16.840.1.101.3.4.2.8", location);
                    case "2.16.840.1.101.3.4.3.7" -> dsa("2.16.840.1.101.3.4.2.9", location);
                    case "2.16.840.1.101.3.4.3.8" -> dsa("2.16.840.1.101.3.4.2.10", location);
                    case "2.16.840.1.101.3.4.3.9" -> ecdsa("2.16.840.1.101.3.4.2.7", location);
                    case "2.16.840.1.101.3.4.3.10" -> ecdsa("2.16.840.1.101.3.4.2.8", location);
                    case "2.16.840.1.101.3.4.3.11" -> ecdsa("2.16.840.1.101.3.4.2.9", location);
                    case "2.16.840.1.101.3.4.3.12" -> ecdsa("2.16.840.1.101.3.4.2.10", location);
                    case "2.16.840.1.101.3.4.3.13" -> rsa("2.16.840.1.101.3.4.2.7", location);
                    case "2.16.840.1.101.3.4.3.14" -> rsa("2.16.840.1.101.3.4.2.8", location);
                    case "2.16.840.1.101.3.4.3.15" -> rsa("2.16.840.1.101.3.4.2.9", location);
                    case "2.16.840.1.101.3.4.3.16" -> rsa("2.16.840.1.101.3.4.2.10", location);
                    case "1.2.156.10197.1.501" ->
                            withDigest(new SM2(location), "1.2.156.10197.1.401");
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

    /** Maps the PSS maskGenAlgorithm field, including the hash declared inside MGF1. */
    @Nonnull
    public Mapping<MaskGenerationFunction> mapMaskGenAlgorithm(
            @Nullable String oid, @Nullable String hashOid, @Nonnull DetectionLocation location) {
        // Only MGF1's parameters identify a nested digest.
        MaskGenerationFunction mask =
                switch (oid) {
                    case "1.2.840.113549.1.1.8" -> {
                        MGF1 mgf = new MGF1(location);
                        DIGESTS.parse(hashOid, location).ifPresent(mgf::put);
                        yield mgf;
                    }
                    case null, default -> null;
                };
        return Mapping.of(oid, hashOid, mask);
    }

    /** Identifiers that can also occur in a key's AlgorithmIdentifier. */
    @Nullable static Algorithm sharedAlgorithm(
            @Nonnull String oid, @Nullable String pssHashOid, @Nonnull DetectionLocation location) {
        return switch (oid) {
            case "1.2.840.113549.1.1.10" -> {
                RSAssaPSS pss = new RSAssaPSS(location);
                DIGESTS.parse(pssHashOid, location).ifPresent(pss::put);
                yield pss;
            }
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
    private static Algorithm rsa(@Nonnull String digestOid, @Nonnull DetectionLocation location) {
        return withDigest(new RSA(Signature.class, location), digestOid);
    }

    @Nonnull
    private static Algorithm dsa(@Nonnull String digestOid, @Nonnull DetectionLocation location) {
        return withDigest(new DSA(location), digestOid);
    }

    @Nonnull
    private static Algorithm ecdsa(@Nonnull String digestOid, @Nonnull DetectionLocation location) {
        return withDigest(new ECDSA(location), digestOid);
    }

    @Nonnull
    private static Algorithm withDigest(@Nonnull Algorithm signature, @Nonnull String digestOid) {
        // Combined signatures always supply a known digest OID from the cases above.
        signature.put(DIGESTS.parse(digestOid, signature.getDetectionContext()).orElseThrow());
        return signature;
    }
}
