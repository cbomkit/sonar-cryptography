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
package com.ibm.mapper.model.algorithms;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordBasedKeyDerivationFunction;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/**
 * OpenSSH's {@code bcrypt} KDF is <a
 * href="https://man.openbsd.org/bcrypt_pbkdf.3">bcrypt_pbkdf</a>. Its parameter set is the number
 * of rounds, not the logarithmic cost of a {@link BCrypt} hash.
 *
 * <p>For an OpenSSH private key, report it alongside the cipher with {@code
 * SecuredBy.withKdf(cipher, new BCryptPBKDF(rounds, location))}.
 */
public final class BCryptPBKDF extends Algorithm implements PasswordBasedKeyDerivationFunction {
    private static final String NAME = "bcrypt_pbkdf";

    public BCryptPBKDF(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, PasswordBasedKeyDerivationFunction.class, detectionLocation);
    }

    public BCryptPBKDF(long rounds, @Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation);
        put(new ParameterSetIdentifier(Long.toString(rounds), detectionLocation));
    }

    @Override
    public @Nonnull String asString() {
        return hasChildOfType(ParameterSetIdentifier.class)
                .map(rounds -> name + "-" + rounds.asString())
                .orElse(name);
    }
}
