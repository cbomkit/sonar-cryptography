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

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.OutputFormat;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.EdDSA;
import com.ibm.mapper.model.algorithms.HSS;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.LMS;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Arrays;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class JcaSignatureMapper implements IMapper {

    private static final String SLH_DSA_PREFIX = "SLH-DSA-";
    private static final String WITH = "-WITH-";

    /**
     * The upper-case names and OIDs of the SLH-DSA and ML-DSA algorithms, each with the node it
     * maps to. They are matched whole, before a name is split into a digest "with" a signature,
     * since {@code HASHWITHSLHDSA} and {@code ML-DSA-44-WITH-SHA512} are not a digest with a
     * signature.
     */
    private static final Map<String, Function<DetectionLocation, Signature>> POST_QUANTUM =
            postQuantumAlgorithms();

    @Nonnull
    @Override
    public Optional<Signature> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        final String upperCaseStr = str.trim().toUpperCase(Locale.ROOT);
        final Function<DetectionLocation, Signature> postQuantum = POST_QUANTUM.get(upperCaseStr);
        if (postQuantum != null) {
            return Optional.of(postQuantum.apply(detectionLocation));
        }
        if (upperCaseStr.startsWith(SLH_DSA_PREFIX) && upperCaseStr.contains(WITH)) {
            return mapHashSlhDsa(upperCaseStr, detectionLocation);
        }

        final String generalizedStr = str.toLowerCase(Locale.ROOT).trim();
        if (!generalizedStr.contains("with")) {
            return map(str, detectionLocation);
        }

        int hashEndPos = generalizedStr.indexOf("with");
        String digestStr = str.substring(0, hashEndPos);
        JcaMessageDigestMapper jcaMessageDigestMapper = new JcaMessageDigestMapper();
        final Optional<MessageDigest> messageDigestOptional =
                jcaMessageDigestMapper.parse(digestStr, detectionLocation);

        int encryptStartPos = hashEndPos + 4;
        String signatureStr = str.substring(encryptStartPos);
        final String format;
        if (generalizedStr.contains("in") && generalizedStr.contains("format")) {
            int inStartPos = generalizedStr.indexOf("in");
            int inEndPos = inStartPos + 2;
            signatureStr = str.substring(encryptStartPos, inStartPos);
            format = str.substring(inEndPos);
        } else {
            format = null;
        }

        return map(signatureStr, detectionLocation)
                .map(signature -> {
                    messageDigestOptional.ifPresent(signature::put);
                    if (format != null) {
                        signature.put(new OutputFormat(format, detectionLocation));
                    }
                    return signature;
                });
    }

    @Nonnull
    private Optional<Signature> map(
            @Nonnull String signature, @Nonnull DetectionLocation detectionLocation) {
        return switch (signature.toUpperCase(Locale.ROOT).trim()) {
            case "ED25519" -> Optional.of(new Ed25519(detectionLocation));
            case "ED448" -> Optional.of(new Ed448(detectionLocation));
            case "EDDSA" -> Optional.of(new EdDSA(detectionLocation));
            case "RSASSA-PSS" -> Optional.of(new RSAssaPSS(detectionLocation));
            case "ECDSA" -> Optional.of(new ECDSA(detectionLocation));
            case "DSA" -> Optional.of(new DSA(detectionLocation));
            case "RSA" -> Optional.of(new RSA(Signature.class, detectionLocation));
            case "HSS" -> Optional.of(new HSS(detectionLocation));
            case "LMS" -> Optional.of(new LMS(detectionLocation));
            default -> Optional.empty();
        };
    }

    /**
     * Names each algorithm as Bouncy Castle registers it, except the HashSLH-DSA parameter sets,
     * which {@link #mapHashSlhDsa} maps. The pure SLH-DSA sets are {@code SLH-DSA-SHA2-128S}.
     * {@code HASH-SLH-DSA} and its alias {@code HASHWITHSLHDSA} take the parameter set, and with it
     * the digest, from the key. HashML-DSA signs with SHA-512, which every HashML-DSA name but
     * {@code HASH-ML-DSA} names.
     *
     * <p>None of these is combined with a digest as in {@code SHA256withSLH-DSA} or {@code
     * SHA512withML-DSA}, which no provider registers. The OIDs are added with and without the
     * {@code OID.} prefix of JCA aliases.
     */
    @Nonnull
    private static Map<String, Function<DetectionLocation, Signature>> postQuantumAlgorithms() {
        final Map<String, Function<DetectionLocation, Signature>> algorithms = new HashMap<>();
        algorithms.put("SLH-DSA", SPHINCSPlus::new);
        algorithms.put("SLHDSA", SPHINCSPlus::new);
        algorithms.put("HASH-SLH-DSA", HashSLHDSA::new);
        algorithms.put("HASHWITHSLHDSA", HashSLHDSA::new);
        algorithms.put("ML-DSA", MLDSA::new);
        algorithms.put("MLDSA", MLDSA::new);
        algorithms.put("HASH-ML-DSA", HashMLDSA::new);
        algorithms.put("SHA512WITHMLDSA", location -> new HashMLDSA(new SHA2(512, location)));
        for (MLDSA.ParameterSet parameterSet : MLDSA.ParameterSet.values()) {
            final int identifier = parameterSet.identifier();
            final Function<DetectionLocation, Signature> pure =
                    location -> new MLDSA(identifier, location);
            algorithms.put("ML-DSA-" + identifier, pure);
            putOid(algorithms, parameterSet.oid(), pure);

            final Function<DetectionLocation, Signature> preHash =
                    location -> new HashMLDSA(identifier, new SHA2(512, location));
            algorithms.put("ML-DSA-" + identifier + "-WITH-SHA512", preHash);
            algorithms.put("SHA512WITHMLDSA" + identifier, preHash);
            putOid(algorithms, parameterSet.hashOid(), preHash);
        }
        for (SPHINCSPlus.ParameterSet parameterSet : SPHINCSPlus.ParameterSet.values()) {
            final Function<DetectionLocation, Signature> pure =
                    location -> new SPHINCSPlus(parameterSet, location);
            algorithms.put(slhDsaName(parameterSet), pure);
            putOid(algorithms, parameterSet.oid(), pure);
            putOid(
                    algorithms,
                    parameterSet.hashOid(),
                    location -> hashSlhDsa(parameterSet, location));
        }
        return Map.copyOf(algorithms);
    }

    private static void putOid(
            @Nonnull Map<String, Function<DetectionLocation, Signature>> algorithms,
            @Nonnull String oid,
            @Nonnull Function<DetectionLocation, Signature> factory) {
        algorithms.put(oid, factory);
        algorithms.put("OID." + oid, factory);
    }

    /**
     * Maps a HashSLH-DSA parameter set as Bouncy Castle names it, such as {@code
     * SLH-DSA-SHA2-128S-WITH-SHA256}: the pure set's name, then the digest without its hyphen.
     * Bouncy Castle registers each set only with the digest its OID pairs it with, so any other
     * digest maps to nothing.
     */
    @Nonnull
    private static Optional<Signature> mapHashSlhDsa(
            @Nonnull String upperCaseStr, @Nonnull DetectionLocation detectionLocation) {
        final int with = upperCaseStr.indexOf(WITH);
        final String name = upperCaseStr.substring(0, with);
        final String digest = upperCaseStr.substring(with + WITH.length());
        return Arrays.stream(SPHINCSPlus.ParameterSet.values())
                .filter(parameterSet -> slhDsaName(parameterSet).equals(name))
                .findFirst()
                .map(parameterSet -> hashSlhDsa(parameterSet, detectionLocation))
                .filter(hashSlhDsa ->
                        hashSlhDsa
                                .getPreHash()
                                .map(preHash -> preHash.asString().replace("-", ""))
                                .filter(digest::equals)
                                .isPresent())
                .map(Signature.class::cast);
    }

    @Nonnull
    private static String slhDsaName(@Nonnull SPHINCSPlus.ParameterSet parameterSet) {
        return SLH_DSA_PREFIX + parameterSet.identifier().toUpperCase(Locale.ROOT);
    }

    /** Returns the HashSLH-DSA node for a set, whose paired digest the algorithm names. */
    @Nonnull
    private static HashSLHDSA hashSlhDsa(
            @Nonnull SPHINCSPlus.ParameterSet parameterSet,
            @Nonnull DetectionLocation detectionLocation) {
        return new HashSLHDSA(
                parameterSet, parameterSet.preHash(detectionLocation, NodeOrigin.DETECTED));
    }
}
