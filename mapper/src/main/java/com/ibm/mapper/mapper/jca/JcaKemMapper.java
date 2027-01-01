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
package com.ibm.mapper.mapper.jca;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.DHKEM;
import com.ibm.mapper.model.algorithms.MLKEM;
import com.ibm.mapper.model.algorithms.XWing;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Locale;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class JcaKemMapper implements IMapper {
    @Nonnull
    @Override
    public Optional<INode> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }

        return switch (str.trim().toUpperCase(Locale.ROOT)) {
            case "DHKEM" -> Optional.of(new DHKEM(detectionLocation));
            case "ML-KEM" -> Optional.of(new MLKEM(detectionLocation));
            case "ML-KEM-512", "2.16.840.1.101.3.4.4.1", "OID.2.16.840.1.101.3.4.4.1" ->
                    Optional.of(new MLKEM(512, detectionLocation));
            case "ML-KEM-768", "2.16.840.1.101.3.4.4.2", "OID.2.16.840.1.101.3.4.4.2" ->
                    Optional.of(new MLKEM(768, detectionLocation));
            case "ML-KEM-1024", "2.16.840.1.101.3.4.4.3", "OID.2.16.840.1.101.3.4.4.3" ->
                    Optional.of(new MLKEM(1024, detectionLocation));
            // Bouncy Castle registers X-WING with the alias XWING and the OID of the draft.
            case "X-WING", "XWING", "1.3.6.1.4.1.62253.25722", "OID.1.3.6.1.4.1.62253.25722" ->
                    Optional.of(new XWing(detectionLocation));
            default -> Optional.empty();
        };
    }
}
