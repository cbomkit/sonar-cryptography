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
package com.ibm.output.cyclondx;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.ascon.Ascon;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.HashSet;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.CycloneDxSchema;
import org.cyclonedx.model.component.crypto.enums.Padding;

/** Registry identifiers from the same offline schema used to validate the 1.7 report. */
final class CryptographyRegistry {
    private static final Set<String> FAMILIES = new HashSet<>();
    private static final Map<String, String> CURVES = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);

    static {
        try (InputStream schema =
                CycloneDxSchema.class.getResourceAsStream("/cryptography-defs.schema.json")) {
            final JsonNode definitions =
                    new ObjectMapper().readTree(schema).required("definitions");
            for (JsonNode family : definitions.required("algorithmFamiliesEnum").required("enum")) {
                FAMILIES.add(family.asText());
            }
            for (JsonNode curve : definitions.required("ellipticCurvesEnum").required("enum")) {
                final String id = curve.asText();
                CURVES.put(id, id);
                CURVES.put(id.substring(id.indexOf('/') + 1), id);
            }
        } catch (IOException e) {
            throw new UncheckedIOException("Cannot read the CycloneDX cryptography registry", e);
        }
    }

    private CryptographyRegistry() {}

    @Nullable static String curve(@Nullable String name) {
        if (name == null) {
            return null;
        }
        // Mappers normalize NIST prime curves to their SEC names. Use one identifier per curve
        // even when another scanner supplies a different alias.
        final String alias =
                switch (name.toLowerCase(Locale.ROOT)) {
                    case "secp192r1", "prime192v1", "nistp192" -> "P-192";
                    case "secp224r1", "nistp224" -> "P-224";
                    case "secp256r1", "prime256v1", "nistp256" -> "P-256";
                    case "secp384r1", "nistp384" -> "P-384";
                    case "secp521r1", "nistp521" -> "P-521";
                    case "edwards25519" -> "Ed25519";
                    case "edwards448" -> "Ed448";
                    case "x25519" -> "Curve25519";
                    case "x448" -> "Curve448";
                    default -> name;
                };
        return CURVES.get(alias);
    }

    @Nullable static String family(
            @Nonnull Algorithm node, @Nullable String curve, @Nullable Padding padding) {
        if (node instanceof SHA2) {
            return "SHA-2";
        }
        if (node instanceof SHA3) {
            return "SHA-3";
        }
        if (node instanceof Ascon) {
            return "Ascon";
        }
        if (node instanceof EllipticCurveAlgorithm) {
            return ecFamily(node, curve);
        }
        // getName() is the mapper's base name, preserved on recasts. asString() also contains
        // parameters and may include other algorithms, so do not infer families from its prefixes.
        final String name = node.getName();
        return switch (name) {
            case "RSA" -> rsaFamily(node, padding);
            case "RSA-PSS" -> "RSASSA-PSS";
            case "x25519", "x448", "XDH" -> "ECDH";
            case "Ed25519", "Ed448" -> "EdDSA";
            case "SHAKE", "cSHAKE", "KMAC", "ParallelHash", "TupleHash" -> "SHA-3";
            case "DESede" -> "3DES";
            case "BLAKE2b", "BLAKE2bp", "BLAKE2s", "BLAKE2sp", "BLAKE2X" -> "BLAKE2";
            case "HashML-DSA" -> "ML-DSA";
            case "HashSLH-DSA" -> "SLH-DSA";
            case "XMSSMT" -> "XMSS";
            case "FFMQV", "ECMQV" -> "MQV";
            case "GOST28147",
                    "GOST341194",
                    "GOSTR341012",
                    "GOSTR341094",
                    "GOSTR341112",
                    "GOSTR34122015" ->
                    "GOST";
            case "SP800_108_CounterKDF", "SP800_108_FeedbackKDF", "SP800_108_DoublePipelineKDF" ->
                    "SP800-108";
            default -> FAMILIES.contains(name) ? name : null;
        };
    }

    @Nullable private static String rsaFamily(@Nonnull Algorithm node, @Nullable Padding padding) {
        if (node.is(Signature.class)) {
            // The mapper represents PSS separately from plain RSA signatures.
            return "RSASSA-PKCS1";
        }
        if (node.is(PublicKeyEncryption.class)) {
            if (padding == Padding.OAEP) {
                return "RSAES-OAEP";
            }
            if (padding == Padding.PKCS1V15) {
                return "RSAES-PKCS1";
            }
        }
        // A bare RSA key does not say which encryption scheme the application uses.
        return null;
    }

    @Nullable private static String ecFamily(@Nonnull Algorithm node, @Nullable String curve) {
        if ("other/Ed25519".equals(curve) || "other/Ed448".equals(curve)) {
            return "EdDSA";
        }
        if ("other/Curve25519".equals(curve)
                || "other/Curve448".equals(curve)
                || node.is(KeyAgreement.class)) {
            return "ECDH";
        }
        return node.is(Signature.class) ? "ECDSA" : null;
    }
}
