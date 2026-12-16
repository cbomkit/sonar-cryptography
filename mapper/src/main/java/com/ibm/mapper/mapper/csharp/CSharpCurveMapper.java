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
import com.ibm.mapper.mapper.NamedCurves;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.curves.Secp192r1;
import com.ibm.mapper.model.curves.Secp224r1;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.mapper.model.curves.Secp384r1;
import com.ibm.mapper.model.curves.Secp521r1;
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

        String normalized = name.trim().toUpperCase(Locale.ROOT);
        return switch (normalized) {
            case "NISTP192" -> Optional.of(new Secp192r1(detectionLocation));
            case "NISTP224" -> Optional.of(new Secp224r1(detectionLocation));
            case "NISTP256", "X962P256V1", "ECDSA_P256", "ECDH_P256" ->
                    Optional.of(new Secp256r1(detectionLocation));
            case "NISTP384", "ECDSA_P384", "ECDH_P384" ->
                    Optional.of(new Secp384r1(detectionLocation));
            case "NISTP521", "ECDSA_P521", "ECDH_P521" ->
                    Optional.of(new Secp521r1(detectionLocation));
            default ->
                    NamedCurves.fromNormalizedName(normalized, detectionLocation)
                            .or(() -> Optional.of(new EllipticCurve(name, detectionLocation)));
        };
    }
}
