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

import com.ibm.mapper.mapper.IMapper;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Maps a decoded ASN.1 identifier in the role selected by the caller. */
public interface Asn1Mapper<T extends ILocatedNode> extends IMapper {
    /**
     * The original inputs remain available even if the OID is unknown in this role or the parameter
     * cannot be resolved. Only a recognized identifier produces a typed node.
     */
    record Mapping<T extends ILocatedNode>(
            @Nullable String oid, @Nullable String parameterOid, @Nonnull Optional<T> node) {
        @Nonnull
        static <T extends ILocatedNode> Mapping<T> of(
                @Nullable String oid, @Nullable String parameterOid, @Nullable T node) {
            // Constructors such as RSA's supply a key OID even for a signature.
            if (node != null && oid != null) {
                node.put(new Oid(oid, node.getDetectionContext()));
            }
            return new Mapping<>(oid, parameterOid, Optional.ofNullable(node));
        }
    }

    @Nonnull
    Mapping<T> map(@Nullable String oid, @Nonnull DetectionLocation location);

    /** For callers that only need the recognized node. */
    @Override
    @Nonnull
    default Optional<T> parse(@Nullable String oid, @Nonnull DetectionLocation location) {
        return map(oid, location).node();
    }
}
