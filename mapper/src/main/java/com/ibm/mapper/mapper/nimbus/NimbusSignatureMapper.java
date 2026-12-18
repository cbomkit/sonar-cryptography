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
package com.ibm.mapper.mapper.nimbus;

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.ECDSA;
import com.ibm.mapper.model.algorithms.Ed25519;
import com.ibm.mapper.model.functionality.Functionality;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class NimbusSignatureMapper implements IMapper {
    @Override
    @Nonnull
    public Optional<INode> parse(@Nullable String provider, @Nonnull DetectionLocation location) {
        // The ECDSA classes support several curves and digests.
        return switch (provider) {
            case "ECDSASigner" -> signature(new ECDSA(location), new Sign(location));
            case "ECDSAVerifier" -> signature(new ECDSA(location), new Verify(location));
            case "Ed25519Signer" -> signature(new Ed25519(location), new Sign(location));
            case "Ed25519Verifier" -> signature(new Ed25519(location), new Verify(location));
            case null, default -> Optional.empty();
        };
    }

    @Nonnull
    private static Optional<INode> signature(
            @Nonnull Algorithm algorithm, @Nonnull Functionality function) {
        algorithm.put(function);
        return Optional.of(algorithm);
    }
}
