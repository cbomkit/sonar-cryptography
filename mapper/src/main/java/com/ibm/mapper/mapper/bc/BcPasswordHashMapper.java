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
package com.ibm.mapper.mapper.bc;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.Argon2;
import com.ibm.mapper.model.algorithms.BCrypt;
import com.ibm.mapper.model.algorithms.Scrypt;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Maps the Bouncy Castle password hashes: {@code SCrypt}, {@code BCrypt}, {@code OpenBSDBCrypt} and
 * Argon2.
 *
 * <p>Argon2 is detected at {@code Argon2Parameters.Builder}, whose {@code type} argument names the
 * variant; that argument is mapped separately by {@link #mapArgon2Variant}. {@code Argon2[i]}
 * stands for the no-argument builder, which selects Argon2i.
 */
public final class BcPasswordHashMapper implements IMapper {

    @Override
    @Nonnull
    public Optional<? extends INode> parse(
            @Nullable String str, @Nonnull DetectionLocation detectionLocation) {
        if (str == null) {
            return Optional.empty();
        }
        final Algorithm algorithm =
                switch (str) {
                    case "SCrypt" -> new Scrypt(detectionLocation);
                    case "BCrypt", "OpenBSDBCrypt" -> new BCrypt(detectionLocation);
                    case "Argon2" -> new Argon2(detectionLocation);
                    case "Argon2[i]" -> new Argon2("i", detectionLocation);
                    default -> {
                        final Algorithm unknown =
                                new Algorithm(
                                        str,
                                        PasswordBasedKeyDerivationFunction.class,
                                        detectionLocation);
                        unknown.put(new Unknown(detectionLocation));
                        yield unknown;
                    }
                };
        algorithm.put(new KeyDerivation(detectionLocation));
        return Optional.of(algorithm);
    }

    /**
     * Maps the {@code type} constant given to {@code Argon2Parameters.Builder} to its variant
     * suffix: {@code ARGON2_d} (0), {@code ARGON2_i} (1) or {@code ARGON2_id} (2).
     */
    @Nonnull
    public static Optional<String> mapArgon2Variant(@Nullable String type) {
        if (type == null) {
            return Optional.empty();
        }
        return switch (type) {
            case "0", "ARGON2_d" -> Optional.of("d");
            case "1", "ARGON2_i" -> Optional.of("i");
            case "2", "ARGON2_id" -> Optional.of("id");
            default -> Optional.empty();
        };
    }
}
