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

import com.ibm.mapper.mapper.NamedCurves;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/** Resolves a named curve from the parameters of an EC key. */
public final class Asn1CurveMapper implements Asn1Mapper<EllipticCurve> {
    @Override
    @Nonnull
    public Mapping<EllipticCurve> map(@Nullable String oid, @Nonnull DetectionLocation location) {
        // The registry also accepts curve names. Only a dotted OID is valid here.
        EllipticCurve curve =
                oid != null && !oid.isEmpty() && Character.isDigit(oid.charAt(0))
                        ? NamedCurves.fromNormalizedName(oid, location).orElse(null)
                        : null;
        return Mapping.of(oid, null, curve);
    }
}
