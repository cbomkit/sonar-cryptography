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
package com.ibm.mapper.mapper.csharp;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.curves.Brainpoolp256r1;
import com.ibm.mapper.model.curves.Brainpoolp384r1;
import com.ibm.mapper.model.curves.Brainpoolp512r1;
import com.ibm.mapper.model.curves.Secp192r1;
import com.ibm.mapper.model.curves.Secp224r1;
import com.ibm.mapper.model.curves.Secp256k1;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.curves.Secp521r1;
import com.ibm.mapper.model.curves.Sect163k1;
import com.ibm.mapper.model.curves.Sect163r2;
import com.ibm.mapper.model.curves.Sect233k1;
import com.ibm.mapper.model.curves.Sect233r1;
import com.ibm.mapper.model.curves.Sect283k1;
import com.ibm.mapper.model.curves.Sect283r1;
import com.ibm.mapper.model.curves.Sect409k1;
import com.ibm.mapper.model.curves.Sect409r1;
import com.ibm.mapper.model.curves.Sect571k1;
import com.ibm.mapper.model.curves.Sect571r1;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Maps .NET identifiers and resolved OpenSSL curve names to inventory curve nodes. */
public final class CSharpCurveMapper implements IMapper {

    @Nonnull
    @Override
    public Optional<EllipticCurve> parse(
            @Nullable String name, @Nonnull DetectionLocation detectionLocation) {
        if (name == null) {
            return Optional.empty();
        }

        return switch (name.trim().toUpperCase(Locale.ROOT)) {
            case "NISTP192", "SECP192R1", "PRIME192V1", "1.2.840.10045.3.1.1" ->
                    Optional.of(new Secp192r1(detectionLocation));
            case "NISTP224", "SECP224R1", "1.3.132.0.33" ->
                    Optional.of(new Secp224r1(detectionLocation));
            case "NISTP256",
                    "SECP256R1",
                    "X962P256V1",
                    "ECDSA_P256",
                    "ECDH_P256",
                    "PRIME256V1",
                    "1.2.840.10045.3.1.7" ->
                    Optional.of(new Secp256r1(detectionLocation));
            case "SECP256K1", "1.3.132.0.10" -> Optional.of(new Secp256k1(detectionLocation));
            case "NISTP384", "SECP384R1", "ECDSA_P384", "ECDH_P384", "1.3.132.0.34" ->
                    Optional.of(new Secp384r1(detectionLocation));
            case "NISTP521", "SECP521R1", "ECDSA_P521", "ECDH_P521", "1.3.132.0.35" ->
                    Optional.of(new Secp521r1(detectionLocation));
            case "BRAINPOOLP256R1", "1.3.36.3.3.2.8.1.1.7" ->
                    Optional.of(new Brainpoolp256r1(detectionLocation));
            case "BRAINPOOLP384R1", "1.3.36.3.3.2.8.1.1.11" ->
                    Optional.of(new Brainpoolp384r1(detectionLocation));
            case "BRAINPOOLP512R1", "1.3.36.3.3.2.8.1.1.13" ->
                    Optional.of(new Brainpoolp512r1(detectionLocation));
            case "SECT163K1", "1.3.132.0.1" -> Optional.of(new Sect163k1(detectionLocation));
            case "SECT163R2", "1.3.132.0.15" -> Optional.of(new Sect163r2(detectionLocation));
            case "SECT233K1", "1.3.132.0.26" -> Optional.of(new Sect233k1(detectionLocation));
            case "SECT233R1", "1.3.132.0.27" -> Optional.of(new Sect233r1(detectionLocation));
            case "SECT283K1", "1.3.132.0.16" -> Optional.of(new Sect283k1(detectionLocation));
            case "SECT283R1", "1.3.132.0.17" -> Optional.of(new Sect283r1(detectionLocation));
            case "SECT409K1", "1.3.132.0.36" -> Optional.of(new Sect409k1(detectionLocation));
            case "SECT409R1", "1.3.132.0.37" -> Optional.of(new Sect409r1(detectionLocation));
            case "SECT571K1", "1.3.132.0.38" -> Optional.of(new Sect571k1(detectionLocation));
            case "SECT571R1", "1.3.132.0.39" -> Optional.of(new Sect571r1(detectionLocation));
            default -> Optional.of(new EllipticCurve(name, detectionLocation));
        };
    }
}
