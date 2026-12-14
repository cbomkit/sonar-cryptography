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
import com.ibm.mapper.model.algorithms.HKDF;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * The algorithm names of {@code javax.crypto.KDF}: the JDK's standard names are {@code
 * HKDF-SHA256}, {@code HKDF-SHA384} and {@code HKDF-SHA512} (Java Security Standard Algorithm
 * Names, "KDF Algorithms"). Providers can also register the RFC 8619 OIDs.
 */
public class JcaKDFMapper implements IMapper {

    @Nonnull
    @Override
    public Optional<HKDF> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }
        return switch (str.trim().toUpperCase(Locale.ROOT)) {
            case "HKDF-SHA256", "1.2.840.113549.1.9.16.3.28", "OID.1.2.840.113549.1.9.16.3.28" ->
                    Optional.of(new HKDF(new SHA2(256, detectionLocation)));
            case "HKDF-SHA384", "1.2.840.113549.1.9.16.3.29", "OID.1.2.840.113549.1.9.16.3.29" ->
                    Optional.of(new HKDF(new SHA2(384, detectionLocation)));
            case "HKDF-SHA512", "1.2.840.113549.1.9.16.3.30", "OID.1.2.840.113549.1.9.16.3.30" ->
                    Optional.of(new HKDF(new SHA2(512, detectionLocation)));
            default -> Optional.empty();
        };
    }
}
