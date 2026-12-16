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
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Oid;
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
import org.apache.commons.lang3.Strings;

public class JcaSignatureMapper implements IMapper {

    private static final String SLH_DSA_PREFIX = "SLH-DSA-";
    private static final String WITH = "-WITH-";
    private static final String DIGEST_SEPARATOR = "with";
    private static final String FORMAT_SEPARATOR = "in";

    /**
     * OIDs and names matched whole, before a name is split into a digest "with" a signature. For
     * example, {@code HASHWITHSLHDSA} and {@code ML-DSA-44-WITH-SHA512} are not a digest with a
     * signature.
     */
    private static final Map<String, Function<DetectionLocation, Signature>> WHOLE_NAMES =
            wholeNames();

    @Nonnull
    @Override
    public Optional<Signature> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        final String name = str.trim();
        final String upperCaseStr = name.toUpperCase(Locale.ROOT);
        final Function<DetectionLocation, Signature> factory = WHOLE_NAMES.get(upperCaseStr);
        if (factory != null) {
            return Optional.of(factory.apply(detectionLocation));
        }
        if (upperCaseStr.startsWith(SLH_DSA_PREFIX) && upperCaseStr.contains(WITH)) {
            return mapHashSlhDsa(upperCaseStr, detectionLocation);
        }

        // Case conversion can change the length, so search the same name we slice.
        final int with = Strings.CI.indexOf(name, DIGEST_SEPARATOR);
        if (with < 0) {
            return map(name, detectionLocation);
        }

        final int schemeStart = with + DIGEST_SEPARATOR.length();
        final int in = Strings.CI.indexOf(name, FORMAT_SEPARATOR, schemeStart);
        final boolean hasFormat = in >= 0 && Strings.CI.indexOf(name, "format", in) >= 0;
        final String scheme = name.substring(schemeStart, hasFormat ? in : name.length());

        return map(scheme, detectionLocation)
                .map(signature -> {
                    new JcaMessageDigestMapper()
                            .parse(name.substring(0, with), detectionLocation)
                            .ifPresent(signature::put);
                    if (hasFormat) {
                        final String format = name.substring(in + FORMAT_SEPARATOR.length());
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
            case "RSASSA-PSS", "RSAPSS" -> Optional.of(rsaPss(detectionLocation));
            case "ECDSA" -> Optional.of(new ECDSA(detectionLocation));
            case "DSA" -> Optional.of(new DSA(detectionLocation));
            case "RSA" -> Optional.of(new RSA(Signature.class, detectionLocation));
            case "HSS" -> Optional.of(new HSS(detectionLocation));
            case "LMS" -> Optional.of(new LMS(detectionLocation));
            default -> Optional.empty();
        };
    }

    @Nonnull
    private static RSAssaPSS rsaPss(@Nonnull DetectionLocation location) {
        final RSAssaPSS pss = new RSAssaPSS(location);
        pss.put(new Oid(RSAssaPSS.OID, location));
        return pss;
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
    private static Map<String, Function<DetectionLocation, Signature>> wholeNames() {
        final Map<String, Function<DetectionLocation, Signature>> algorithms = new HashMap<>();
        putOid(algorithms, RSAssaPSS.OID, JcaSignatureMapper::rsaPss);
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
