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
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Digest identifiers, including the independent digestAlgorithm field of a CMS SignerInfo. */
public final class Asn1DigestMapper implements Asn1Mapper<Algorithm> {
    // Combined signature identifiers select their digest using these same OIDs.
    static final String MD2_OID = "1.2.840.113549.2.2";
    static final String MD4_OID = "1.2.840.113549.2.4";
    static final String MD5_OID = "1.2.840.113549.2.5";
    static final String SHA1_OID = "1.3.14.3.2.26";
    static final String SHA256_OID = "2.16.840.1.101.3.4.2.1";
    static final String SHA384_OID = "2.16.840.1.101.3.4.2.2";
    static final String SHA512_OID = "2.16.840.1.101.3.4.2.3";
    static final String SHA224_OID = "2.16.840.1.101.3.4.2.4";
    static final String SHA512_224_OID = "2.16.840.1.101.3.4.2.5";
    static final String SHA512_256_OID = "2.16.840.1.101.3.4.2.6";
    static final String SHA3_224_OID = "2.16.840.1.101.3.4.2.7";
    static final String SHA3_256_OID = "2.16.840.1.101.3.4.2.8";
    static final String SHA3_384_OID = "2.16.840.1.101.3.4.2.9";
    static final String SHA3_512_OID = "2.16.840.1.101.3.4.2.10";
    static final String RIPEMD160_OID = "1.3.36.3.2.1";
    static final String SM3_OID = "1.2.156.10197.1.401";

    private static final String SHAKE128_OID = "2.16.840.1.101.3.4.2.11";
    private static final String SHAKE256_OID = "2.16.840.1.101.3.4.2.12";

    @Override
    @Nonnull
    public Mapping<Algorithm> map(@Nullable String oid, @Nonnull DetectionLocation location) {
        // Match the decoded OID exactly, including the two truncated SHA-512 variants.
        Algorithm digest =
                switch (oid) {
                    case MD2_OID -> new MD2(location);
                    case MD4_OID -> new MD4(location);
                    case MD5_OID -> new MD5(location);
                    case SHA1_OID -> new SHA(location);
                    case SHA256_OID -> new SHA2(256, location);
                    case SHA384_OID -> new SHA2(384, location);
                    case SHA512_OID -> new SHA2(512, location);
                    case SHA224_OID -> new SHA2(224, location);
                    case SHA512_224_OID -> new SHA2(224, new SHA2(512, location), location);
                    case SHA512_256_OID -> new SHA2(256, new SHA2(512, location), location);
                    case SHA3_224_OID -> new SHA3(224, location);
                    case SHA3_256_OID -> new SHA3(256, location);
                    case SHA3_384_OID -> new SHA3(384, location);
                    case SHA3_512_OID -> new SHA3(512, location);
                    case SHAKE128_OID -> new SHAKE(128, location);
                    case SHAKE256_OID -> new SHAKE(256, location);
                    case RIPEMD160_OID -> new RIPEMD(160, location);
                    case SM3_OID -> new SM3(location);
                    case null, default -> null;
                };
        return Mapping.of(oid, null, digest);
    }
}
