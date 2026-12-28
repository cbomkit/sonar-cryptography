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
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.algorithms.MD2;
import com.ibm.mapper.model.algorithms.MD4;
import com.ibm.mapper.model.algorithms.MD5;
import com.ibm.mapper.model.algorithms.RIPEMD;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.SM3;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Arrays;
import java.util.Map;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Digest identifiers, including the independent digestAlgorithm field of a CMS SignerInfo. */
public final class Asn1DigestMapper implements Asn1Mapper<Algorithm> {
    private static final Map<String, Digest> BY_OID =
            Arrays.stream(Digest.values())
                    .collect(
                            Collectors.toUnmodifiableMap(
                                    digest -> digest.oid, Function.identity()));

    // Combined signature OIDs name these same digests.
    enum Digest {
        MD2("1.2.840.113549.2.2", MD2::new),
        MD4("1.2.840.113549.2.4", MD4::new),
        MD5("1.2.840.113549.2.5", MD5::new),
        SHA1("1.3.14.3.2.26", SHA::new),
        SHA256("2.16.840.1.101.3.4.2.1", location -> new SHA2(256, location)),
        SHA384("2.16.840.1.101.3.4.2.2", location -> new SHA2(384, location)),
        SHA512("2.16.840.1.101.3.4.2.3", location -> new SHA2(512, location)),
        SHA224("2.16.840.1.101.3.4.2.4", location -> new SHA2(224, location)),
        SHA512_224(
                "2.16.840.1.101.3.4.2.5",
                location -> new SHA2(224, new SHA2(512, location), location)),
        SHA512_256(
                "2.16.840.1.101.3.4.2.6",
                location -> new SHA2(256, new SHA2(512, location), location)),
        SHA3_224("2.16.840.1.101.3.4.2.7", location -> new SHA3(224, location)),
        SHA3_256("2.16.840.1.101.3.4.2.8", location -> new SHA3(256, location)),
        SHA3_384("2.16.840.1.101.3.4.2.9", location -> new SHA3(384, location)),
        SHA3_512("2.16.840.1.101.3.4.2.10", location -> new SHA3(512, location)),
        SHAKE128("2.16.840.1.101.3.4.2.11", location -> new SHAKE(128, location)),
        SHAKE256("2.16.840.1.101.3.4.2.12", location -> new SHAKE(256, location)),
        RIPEMD160("1.3.36.3.2.1", location -> new RIPEMD(160, location)),
        SM3("1.2.156.10197.1.401", SM3::new);

        @Nonnull private final String oid;
        @Nonnull private final Function<DetectionLocation, Algorithm> factory;

        Digest(@Nonnull String oid, @Nonnull Function<DetectionLocation, Algorithm> factory) {
            this.oid = oid;
            this.factory = factory;
        }

        @Nonnull
        Algorithm create(@Nonnull DetectionLocation location) {
            Algorithm digest = factory.apply(location);
            digest.put(new Oid(oid, location));
            return digest;
        }
    }

    @Override
    @Nonnull
    public Mapping<Algorithm> map(@Nullable String oid, @Nonnull DetectionLocation location) {
        return new Mapping<>(
                oid,
                null,
                Optional.ofNullable(oid).map(BY_OID::get).map(digest -> digest.create(location)));
    }
}
