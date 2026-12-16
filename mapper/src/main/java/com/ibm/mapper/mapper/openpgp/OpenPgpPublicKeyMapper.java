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
package com.ibm.mapper.mapper.openpgp;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.algorithms.ECDH;
import com.ibm.mapper.model.algorithms.ECDSA;
import javax.annotation.Nonnull;

/** Resolves the public algorithm of an OpenPGP key or subkey (RFC 9580, Sections 9.1 and 9.2). */
public final class OpenPgpPublicKeyMapper {
    /**
     * The packet distinguishes ECDH from ECDSA when the decoded key only identifies EC. A more
     * specific mapping takes precedence, notably for legacy X25519 keys with packet ID 18.
     */
    @Nonnull
    public Algorithm resolve(int algorithmId, @Nonnull Algorithm decoded) {
        final boolean genericEc =
                decoded.is(PublicKeyEncryption.class)
                        && (decoded instanceof EllipticCurveAlgorithm
                                || "EC".equalsIgnoreCase(decoded.getName().trim()));
        if (!genericEc) {
            return decoded;
        }

        return switch (algorithmId) {
            case 18 -> withKeyParameters(new ECDH(decoded.getDetectionContext()), decoded);
            case 19 -> withKeyParameters(new ECDSA(decoded.getDetectionContext()), decoded);
            default -> decoded;
        };
    }

    @Nonnull
    private static Algorithm withKeyParameters(
            @Nonnull Algorithm resolved, @Nonnull Algorithm decoded) {
        decoded.hasChildOfType(EllipticCurve.class).ifPresent(resolved::put);
        decoded.hasChildOfType(KeyLength.class).ifPresent(resolved::put);
        return resolved;
    }
}
