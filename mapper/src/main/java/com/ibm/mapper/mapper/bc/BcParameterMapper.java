/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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
package com.ibm.mapper.mapper.bc;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.algorithms.HashMLDSA;
import com.ibm.mapper.model.algorithms.HashSLHDSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class BcParameterMapper implements IMapper {

    private static final Pattern SLH_DSA =
            Pattern.compile("(sha2|shake)_(128[sf]|192[sf]|256[sf])(?:_with_(\\w+))?");
    private static final Pattern MAYO = Pattern.compile("mayo([1-5])");
    private static final Pattern SNOVA =
            Pattern.compile("SNOVA_(\\d+_\\d+_\\d+(?:_SHAKE)?_[SE]SK)");

    @Nonnull
    @Override
    public Optional<? extends INode> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }
        return map(str, detectionLocation);
    }

    @Nonnull
    private Optional<? extends INode> map(
            @Nonnull String algorithmParameter, @Nonnull DetectionLocation detectionLocation) {
        return switch (algorithmParameter) {
            case "ml_kem_1024" ->
                    Optional.of(new ParameterSetIdentifier("1024", detectionLocation));
            case "ml_kem_768" -> Optional.of(new ParameterSetIdentifier("768", detectionLocation));
            case "ml_kem_512" -> Optional.of(new ParameterSetIdentifier("512", detectionLocation));
            case "ml_dsa_44" -> Optional.of(new ParameterSetIdentifier("44", detectionLocation));
            case "ml_dsa_65" -> Optional.of(new ParameterSetIdentifier("65", detectionLocation));
            case "ml_dsa_87" -> Optional.of(new ParameterSetIdentifier("87", detectionLocation));
            case "ml_dsa_44_with_sha512" ->
                    Optional.of(new HashMLDSA(44, new SHA2(512, detectionLocation)));
            case "ml_dsa_65_with_sha512" ->
                    Optional.of(new HashMLDSA(65, new SHA2(512, detectionLocation)));
            case "ml_dsa_87_with_sha512" ->
                    Optional.of(new HashMLDSA(87, new SHA2(512, detectionLocation)));
            default ->
                    mapSlhDsa(algorithmParameter, detectionLocation)
                            .or(() -> mapMultivariate(algorithmParameter, detectionLocation))
                            .or(() ->
                                    Optional.of(
                                            new ParameterSetIdentifier(
                                                    algorithmParameter, detectionLocation)));
        };
    }

    /**
     * Maps an {@code SLHDSAParameters} constant such as {@code sha2_128s}, or a pre-hash one such
     * as {@code sha2_128s_with_sha256}, to the FIPS 205 parameter set. A pre-hash constant yields a
     * HashSLH-DSA node carrying the digest, which the signer's node absorbs when they are merged;
     * the merge keeps this node, so it must be the one that marks the signature as pre-hash.
     *
     * <p>A pre-hash constant therefore makes even the pure {@code SLHDSASigner} report HashSLH-DSA,
     * and the same holds for ML-DSA. Bouncy Castle rejects that pairing at {@code init}, so no
     * signature is made; the key's parameter set is reported as written rather than dropped.
     */
    @Nonnull
    private static Optional<INode> mapSlhDsa(
            @Nonnull String parameter, @Nonnull DetectionLocation detectionLocation) {
        final Matcher matcher = SLH_DSA.matcher(parameter);
        if (!matcher.matches()) {
            return Optional.empty();
        }
        final String parameterSet =
                matcher.group(1).toUpperCase(Locale.ROOT) + "-" + matcher.group(2);
        final String preHash = matcher.group(3);
        if (preHash == null) {
            return Optional.of(new ParameterSetIdentifier(parameterSet, detectionLocation));
        }
        final MessageDigest digest =
                switch (preHash) {
                    case "sha256" -> new SHA2(256, detectionLocation);
                    case "sha512" -> new SHA2(512, detectionLocation);
                    case "shake128" -> new SHAKE(128, detectionLocation);
                    case "shake256" -> new SHAKE(256, detectionLocation);
                    default -> null;
                };
        if (digest == null) {
            return Optional.empty();
        }
        final HashSLHDSA hashSlhDsa = new HashSLHDSA(parameterSet, detectionLocation);
        hashSlhDsa.put(digest);
        return Optional.of(hashSlhDsa);
    }

    /**
     * Maps a {@code MayoParameters} constant ({@code mayo1}) or a {@code SnovaParameters} one
     * ({@code SNOVA_24_5_4_SHAKE_ESK}) to the parameter set the {@code MAYO} or {@code SNOVA} node
     * appends to its name.
     */
    @Nonnull
    private static Optional<INode> mapMultivariate(
            @Nonnull String parameter, @Nonnull DetectionLocation detectionLocation) {
        final Matcher mayo = MAYO.matcher(parameter);
        if (mayo.matches()) {
            return Optional.of(new ParameterSetIdentifier(mayo.group(1), detectionLocation));
        }
        final Matcher snova = SNOVA.matcher(parameter);
        if (snova.matches()) {
            return Optional.of(new ParameterSetIdentifier(snova.group(1), detectionLocation));
        }
        return Optional.empty();
    }
}
