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
import com.ibm.mapper.model.OutputFormat;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.algorithms.Ed448;
import com.ibm.mapper.model.algorithms.EdDSA;
import com.ibm.mapper.model.algorithms.HSS;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.LMS;
import com.ibm.mapper.model.algorithms.MLDSA;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SPHINCSPlus;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class JcaSignatureMapper implements IMapper {

    private static final String NIST_SIGNATURE_ARC = "2.16.840.1.101.3.4.3.";
    private static final int ML_DSA_ARC = 17;
    private static final int SLH_DSA_ARC = 20;
    private static final int HASH_SLH_DSA_ARC = 35;

    /** FIPS 204 parameter sets, in the order of their OID arcs from {@value #ML_DSA_ARC}. */
    private static final List<Integer> ML_DSA_PARAMETER_SETS = List.of(44, 65, 87);

    /**
     * FIPS 205 parameter sets, in the order of their OID arcs from {@value #SLH_DSA_ARC} and, for
     * HashSLH-DSA, from {@value #HASH_SLH_DSA_ARC}.
     */
    private static final List<String> SLH_DSA_PARAMETER_SETS =
            List.of(
                    "SHA2-128s",
                    "SHA2-128f",
                    "SHA2-192s",
                    "SHA2-192f",
                    "SHA2-256s",
                    "SHA2-256f",
                    "SHAKE-128s",
                    "SHAKE-128f",
                    "SHAKE-192s",
                    "SHAKE-192f",
                    "SHAKE-256s",
                    "SHAKE-256f");

    /**
     * The OID arc under {@value #NIST_SIGNATURE_ARC} of each upper-case name and OID that names an
     * ML-DSA or SLH-DSA parameter set, so that a name and its OID map to the same node.
     */
    private static final Map<String, Integer> PARAMETER_SET_ARCS = parameterSetArcs();

    @Nonnull
    @Override
    public Optional<Signature> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        // Matched whole, since a HashSLH-DSA name such as SLH-DSA-SHA2-128S-WITH-SHA256 is not a
        // digest "with" a signature
        final Integer arc = PARAMETER_SET_ARCS.get(str.trim().toUpperCase(Locale.ROOT));
        if (arc != null) {
            return Optional.of(mapParameterSet(arc, detectionLocation));
        }

        final String generalizedStr = str.toLowerCase().trim();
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
        return switch (signature.toUpperCase().trim()) {
            case "ED25519" -> Optional.of(new Ed25519(detectionLocation));
            case "ED448" -> Optional.of(new Ed448(detectionLocation));
            case "EDDSA" -> Optional.of(new EdDSA(detectionLocation));
            case "RSASSA-PSS" -> Optional.of(new RSAssaPSS(detectionLocation));
            case "ECDSA" -> Optional.of(new ECDSA(detectionLocation));
            case "DSA" -> Optional.of(new DSA(detectionLocation));
            case "RSA" -> Optional.of(new RSA(Signature.class, detectionLocation));
            case "ML-DSA" -> Optional.of(new MLDSA(detectionLocation));
            case "ML-DSA-44" -> Optional.of(new MLDSA(44, detectionLocation));
            case "ML-DSA-65" -> Optional.of(new MLDSA(65, detectionLocation));
            case "ML-DSA-87" -> Optional.of(new MLDSA(87, detectionLocation));
            case "SLH-DSA" -> Optional.of(new SPHINCSPlus(detectionLocation));
            case "HSS" -> Optional.of(new HSS(detectionLocation));
            case "LMS" -> Optional.of(new LMS(detectionLocation));
            default -> Optional.empty();
        };
    }

    /**
     * Names each parameter set as Bouncy Castle registers it: {@code SLH-DSA-SHA2-128S}, and for
     * HashSLH-DSA {@code SLH-DSA-SHA2-128S-WITH-SHA256}, which only accepts the paired digest. The
     * OIDs are added with and without the {@code OID.} prefix of JCA aliases.
     */
    @Nonnull
    private static Map<String, Integer> parameterSetArcs() {
        final Map<String, Integer> arcs = new HashMap<>();
        for (int i = 0; i < ML_DSA_PARAMETER_SETS.size(); i++) {
            putOid(arcs, ML_DSA_ARC + i);
        }
        for (int i = 0; i < SLH_DSA_PARAMETER_SETS.size(); i++) {
            final String parameterSet = SLH_DSA_PARAMETER_SETS.get(i);
            final String name = "SLH-DSA-" + parameterSet.toUpperCase(Locale.ROOT);
            arcs.put(name, SLH_DSA_ARC + i);
            arcs.put(name + "-WITH-" + slhDsaPreHashName(parameterSet), HASH_SLH_DSA_ARC + i);
            putOid(arcs, SLH_DSA_ARC + i);
            putOid(arcs, HASH_SLH_DSA_ARC + i);
        }
        return Map.copyOf(arcs);
    }

    private static void putOid(@Nonnull Map<String, Integer> arcs, int arc) {
        arcs.put(NIST_SIGNATURE_ARC + arc, arc);
        arcs.put("OID." + NIST_SIGNATURE_ARC + arc, arc);
    }

    @Nonnull
    private static Signature mapParameterSet(
            int arc, @Nonnull DetectionLocation detectionLocation) {
        if (arc < SLH_DSA_ARC) {
            return new MLDSA(ML_DSA_PARAMETER_SETS.get(arc - ML_DSA_ARC), detectionLocation);
        }
        if (arc < HASH_SLH_DSA_ARC) {
            return new SPHINCSPlus(
                    SLH_DSA_PARAMETER_SETS.get(arc - SLH_DSA_ARC), detectionLocation);
        }
        final String parameterSet = SLH_DSA_PARAMETER_SETS.get(arc - HASH_SLH_DSA_ARC);
        final HashSLHDSA hashSlhDsa = new HashSLHDSA(parameterSet, detectionLocation);
        // named by the algorithm, so detected rather than enriched
        hashSlhDsa.put(slhDsaPreHash(parameterSet, detectionLocation));
        return hashSlhDsa;
    }

    /**
     * Returns Bouncy Castle's name for the digest that FIPS 205 pairs with a parameter set in the
     * HashSLH-DSA OIDs: SHA-256 for SHA2-128s and SHA2-128f, SHA-512 for the other SHA2 sets,
     * SHAKE128 for SHAKE-128s and SHAKE-128f, and SHAKE256 for the other SHAKE sets.
     */
    @Nonnull
    private static String slhDsaPreHashName(@Nonnull String parameterSet) {
        if (parameterSet.startsWith("SHA2-128")) {
            return "SHA256";
        } else if (parameterSet.startsWith("SHA2-")) {
            return "SHA512";
        } else if (parameterSet.startsWith("SHAKE-128")) {
            return "SHAKE128";
        }
        return "SHAKE256";
    }

    @Nonnull
    private static MessageDigest slhDsaPreHash(
            @Nonnull String parameterSet, @Nonnull DetectionLocation detectionLocation) {
        return switch (slhDsaPreHashName(parameterSet)) {
            case "SHA256" -> new SHA2(256, detectionLocation);
            case "SHA512" -> new SHA2(512, detectionLocation);
            case "SHAKE128" -> new SHAKE(128, detectionLocation);
            default -> new SHAKE(256, detectionLocation);
        };
    }
}
