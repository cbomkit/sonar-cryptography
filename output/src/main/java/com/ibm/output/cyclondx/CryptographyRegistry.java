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

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.ascon.Ascon;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Padding;

/** Translate mapper names and parameters to identifiers supported by CycloneDX Core. */
final class CryptographyRegistry {
    private CryptographyRegistry() {}

    @Nullable static String curve(@Nullable String name) {
        if (name == null) {
            return null;
        }
        // Use the registry's primary identifier: the standard body's name where the curve has one
        // (nist/P-256, nist/K-163), not one of its aliases. A name already qualified with its
        // namespace, or one without an alias, resolves directly.
        final String key = name.toLowerCase(Locale.ROOT);
        final String alias =
                switch (key) {
                    case "secp192r1", "prime192v1", "nistp192" -> "p-192";
                    case "secp224r1", "nistp224" -> "p-224";
                    case "secp256r1", "prime256v1", "nistp256" -> "p-256";
                    case "secp384r1", "nistp384" -> "p-384";
                    case "secp521r1", "nistp521" -> "p-521";
                    case "sect163k1" -> "k-163";
                    case "sect233k1" -> "k-233";
                    case "sect283k1" -> "k-283";
                    case "sect409k1" -> "k-409";
                    case "sect571k1" -> "k-571";
                    case "sect163r2" -> "b-163";
                    case "sect233r1" -> "b-233";
                    case "sect283r1" -> "b-283";
                    case "sect409r1" -> "b-409";
                    case "sect571r1" -> "b-571";
                    case "edwards25519" -> "ed25519";
                    case "edwards448" -> "ed448";
                    case "x25519" -> "curve25519";
                    case "x448" -> "curve448";
                    default -> key;
                };
        return GeneratedCryptographyRegistry.CURVES.get(alias);
    }

    @Nullable static String family(
            @Nonnull Algorithm node,
            @Nullable String curve,
            @Nullable Padding padding,
            @Nullable List<CryptoFunction> functions) {
        final String family = familyName(node, curve, padding, functions);
        return family != null && GeneratedCryptographyRegistry.FAMILIES.contains(family)
                ? family
                : null;
    }

    @Nullable private static String familyName(
            @Nonnull Algorithm node,
            @Nullable String curve,
            @Nullable Padding padding,
            @Nullable List<CryptoFunction> functions) {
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
        // The registry adds families independently of Core; those not yet in the bundled copy are
        // dropped by family() until Core ships them.
        final String name = node.getName();
        return switch (name) {
            case "RSA" -> rsaFamily(node, padding, functions);
            case "RSA-PSS" -> "RSASSA-PSS";
            case "ANSI X9.31" -> "RSA-X931";
            case "x25519", "x448", "XDH" -> "ECDH";
            case "Ed25519", "Ed448" -> "EdDSA";
            case "SHAKE", "cSHAKE", "KMAC", "ParallelHash", "TupleHash" -> "SHA-3";
            case "DESede" -> "3DES";
            case "BLAKE2b", "BLAKE2bp", "BLAKE2s", "BLAKE2sp", "BLAKE2X" -> "BLAKE2";
            case "HashML-DSA" -> "ML-DSA";
            case "HashSLH-DSA" -> "SLH-DSA";
            case "XMSSMT" -> "XMSS";
            case "HSS" -> "LMS";
            case "FFMQV", "ECMQV" -> "MQV";
            case "ANSI-KDF-X9.42", "ANSI-KDF-X9.63" -> "ANSI-KDF";
            case "Classic McEliece" -> "Classic-McEliece";
            case "GOST28147",
                    "GOST341194",
                    "GOSTR341012",
                    "GOSTR341094",
                    "GOSTR341112",
                    "GOSTR34122015" ->
                    "GOST";
            case "SP800_108_CounterKDF", "SP800_108_FeedbackKDF", "SP800_108_DoublePipelineKDF" ->
                    "SP800-108";
            default -> name;
        };
    }

    /**
     * RSA names a key, not a scheme. The reorganizer recasts RSA signatures as signature nodes, so
     * an encryption node is a scheme only when its padding says which one and it does not also
     * sign. A node that both signs and encrypts is one key used for two schemes.
     */
    @Nullable private static String rsaFamily(
            @Nonnull Algorithm node,
            @Nullable Padding padding,
            @Nullable List<CryptoFunction> functions) {
        if (node.is(Signature.class)) {
            // The mapper represents PSS separately from plain RSA signatures.
            return "RSASSA-PKCS1";
        }
        if (!node.is(PublicKeyEncryption.class)
                || uses(functions, CryptoFunction.SIGN, CryptoFunction.VERIFY)) {
            return null;
        }
        if (padding == Padding.OAEP) {
            return "RSAES-OAEP";
        }
        if (padding == Padding.PKCS1V15) {
            return "RSAES-PKCS1";
        }
        // A bare RSA key does not say which scheme the application uses.
        return null;
    }

    private static boolean uses(
            @Nullable List<CryptoFunction> functions, @Nonnull CryptoFunction... any) {
        return functions != null && Arrays.stream(any).anyMatch(functions::contains);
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
