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
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.algorithms.DH;
import com.ibm.mapper.model.algorithms.DSA;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ElGamal;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.X25519;
import com.ibm.mapper.model.algorithms.X448;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Key AlgorithmIdentifiers from SubjectPublicKeyInfo or PrivateKeyInfo. */
public final class Asn1KeyMapper implements Asn1Mapper<Algorithm> {
    private static final Asn1CurveMapper CURVES = new Asn1CurveMapper();

    @Override
    @Nonnull
    public Mapping<Algorithm> map(@Nullable String oid, @Nonnull DetectionLocation location) {
        return map(oid, null, location);
    }

    /**
     * Supply the named curve OID for EC and ECDH, or the PSS hashAlgorithm OID for a restricted PSS
     * key. Missing or unreadable parameters leave the key algorithm unqualified.
     */
    @Nonnull
    public Mapping<Algorithm> map(
            @Nullable String oid,
            @Nullable String parameterOid,
            @Nonnull DetectionLocation location) {
        // A key identifier alone does not imply the issuer's signature scheme.
        Algorithm key =
                switch (oid) {
                    case RSA.OID, "2.5.8.1.1" -> new RSA(location);
                    case DSA.OID -> new DSA(location);
                    case DH.PKCS3_OID, "1.2.840.10046.2.1" -> new DH(KeyAgreement.class, location);
                    case "1.3.14.7.2.1.1" -> new ElGamal(location);
                    case "1.2.840.10045.2.1" ->
                            CURVES.parse(parameterOid, location)
                                    .map(EllipticCurveAlgorithm::new)
                                    .orElseGet(() -> new EllipticCurveAlgorithm(location));
                    case ECDH.OID ->
                            CURVES.parse(parameterOid, location)
                                    .map(ECDH::new)
                                    .orElseGet(() -> new ECDH(location));
                    case "1.3.101.110" -> new X25519(location);
                    case "1.3.101.111" -> new X448(location);
                    case "2.16.840.1.101.3.4.4.1" -> new MLKEM(512, location);
                    case "2.16.840.1.101.3.4.4.2" -> new MLKEM(768, location);
                    case "2.16.840.1.101.3.4.4.3" -> new MLKEM(1024, location);
                    case null -> null;
                    default -> Asn1SignatureMapper.sharedAlgorithm(oid, parameterOid, location);
                };
        return Mapping.of(oid, parameterOid, key);
    }
}
