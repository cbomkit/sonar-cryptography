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
package com.ibm.mapper.model.algorithms;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Arrays;
import java.util.Optional;
import java.util.function.BiFunction;
import javax.annotation.Nonnull;

/**
 * <h2>SLH-DSA (Stateless Hash-Based Digital Signature Algorithm)</h2>
 *
 * <p>
 *
 * <h3>Specification</h3>
 *
 * <ul>
 *   <li>https://sphincs.org
 *   <li>https://csrc.nist.gov/pubs/fips/205/final
 *   <li>https://cyclonedx.org/schema/cryptography-defs.json (algorithmName: SLH-DSA)
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   <li>SPHINCS+
 * </ul>
 *
 * <p>This class is pure SLH-DSA; the pre-hash variant is {@link HashSLHDSA}. A digest child does
 * not make a node pre-hash. On pure SLH-DSA it is a digest applied to the message before signing,
 * as Bouncy Castle's {@code DigestingMessageSigner} does, and the signature stays pure SLH-DSA, so
 * such a digest is kept as a child but is part of neither the name nor the OID.
 */
public class SPHINCSPlus extends Algorithm implements Signature {

    private static final String NAME = "SLH-DSA";

    /** Returns {@code SLH-DSA[-{parameterSet}]} as in the CycloneDX registry. */
    @Override
    public @Nonnull String asString() {
        StringBuilder builtName = new StringBuilder(this.name);
        Optional<INode> parameterSetIdentifier = this.hasChildOfType(ParameterSetIdentifier.class);
        parameterSetIdentifier.ifPresent(node -> builtName.append("-").append(node.asString()));
        return builtName.toString();
    }

    public SPHINCSPlus(@Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation, NAME);
    }

    /** For {@link HashSLHDSA}, which differs from pure SLH-DSA in name only. */
    protected SPHINCSPlus(@Nonnull DetectionLocation detectionLocation, @Nonnull String name) {
        super(name, Signature.class, detectionLocation);
    }

    public SPHINCSPlus(MessageDigest messageDigest) {
        this(messageDigest.getDetectionContext());
        this.put(messageDigest);
    }

    /**
     * Constructs an SLH-DSA node carrying a FIPS 205 parameter set identifier, e.g. {@code
     * "SHA2-128s"} or {@code "SHAKE-256f"}, so that {@link #asString()} yields {@code
     * "SLH-DSA-SHA2-128s"}. Used by the C# {@code SlhDsaAlgorithm}-parameterized detection rules
     * (see {@code DotNetSlhDsa}), which can recover the exact parameter set from the enum member
     * name at the call site.
     */
    public SPHINCSPlus(
            @Nonnull String parameterSetIdentifier, @Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation);
        this.put(new ParameterSetIdentifier(parameterSetIdentifier, detectionLocation));
    }

    /**
     * The FIPS 205 parameter sets, with their OIDs for SLH-DSA and HashSLH-DSA and the digest that
     * HashSLH-DSA pairs with each set in those OIDs.
     */
    public enum ParameterSet {
        SHA2_128S("SHA2-128s", 20, 35, PreHash.SHA256),
        SHA2_128F("SHA2-128f", 21, 36, PreHash.SHA256),
        SHA2_192S("SHA2-192s", 22, 37, PreHash.SHA512),
        SHA2_192F("SHA2-192f", 23, 38, PreHash.SHA512),
        SHA2_256S("SHA2-256s", 24, 39, PreHash.SHA512),
        SHA2_256F("SHA2-256f", 25, 40, PreHash.SHA512),
        SHAKE_128S("SHAKE-128s", 26, 41, PreHash.SHAKE128),
        SHAKE_128F("SHAKE-128f", 27, 42, PreHash.SHAKE128),
        SHAKE_192S("SHAKE-192s", 28, 43, PreHash.SHAKE256),
        SHAKE_192F("SHAKE-192f", 29, 44, PreHash.SHAKE256),
        SHAKE_256S("SHAKE-256s", 30, 45, PreHash.SHAKE256),
        SHAKE_256F("SHAKE-256f", 31, 46, PreHash.SHAKE256);

        private static final String NIST_SIGNATURE_ARC = "2.16.840.1.101.3.4.3.";

        @Nonnull private final String identifier;
        private final int arc;
        private final int hashArc;
        @Nonnull private final PreHash preHash;

        ParameterSet(@Nonnull String identifier, int arc, int hashArc, @Nonnull PreHash preHash) {
            this.identifier = identifier;
            this.arc = arc;
            this.hashArc = hashArc;
            this.preHash = preHash;
        }

        /** Returns the identifier in its FIPS 205 spelling, such as {@code SHA2-128s}. */
        @Nonnull
        public String identifier() {
            return identifier;
        }

        @Nonnull
        public String oid() {
            return NIST_SIGNATURE_ARC + arc;
        }

        @Nonnull
        public String hashOid() {
            return NIST_SIGNATURE_ARC + hashArc;
        }

        /**
         * Returns the paired digest as Bouncy Castle names it in a HashSLH-DSA algorithm, such as
         * {@code SHA256} in {@code SLH-DSA-SHA2-128S-WITH-SHA256}.
         */
        @Nonnull
        public String preHashName() {
            return preHash.name;
        }

        /** Returns a node for the paired digest; the SHAKE digests are extendable-output. */
        @Nonnull
        public MessageDigest preHash(
                @Nonnull DetectionLocation detectionLocation, @Nonnull NodeOrigin origin) {
            return preHash.factory.apply(detectionLocation, origin);
        }

        /** Returns the parameter set with this identifier in its FIPS 205 spelling, if any. */
        @Nonnull
        public static Optional<ParameterSet> of(@Nonnull String identifier) {
            return Arrays.stream(values())
                    .filter(parameterSet -> parameterSet.identifier.equals(identifier))
                    .findFirst();
        }
    }

    /** The digests FIPS 205 pairs with parameter sets for HashSLH-DSA. */
    private enum PreHash {
        SHA256("SHA256", (location, origin) -> new SHA2(256, location, origin)),
        SHA512("SHA512", (location, origin) -> new SHA2(512, location, origin)),
        SHAKE128("SHAKE128", (location, origin) -> new SHAKE(128, location, origin)),
        SHAKE256("SHAKE256", (location, origin) -> new SHAKE(256, location, origin));

        @Nonnull private final String name;
        @Nonnull private final BiFunction<DetectionLocation, NodeOrigin, MessageDigest> factory;

        PreHash(
                @Nonnull String name,
                @Nonnull BiFunction<DetectionLocation, NodeOrigin, MessageDigest> factory) {
            this.name = name;
            this.factory = factory;
        }
    }
}
