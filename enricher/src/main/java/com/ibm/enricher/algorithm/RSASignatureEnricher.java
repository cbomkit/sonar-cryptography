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
package com.ibm.enricher.algorithm;

import com.ibm.enricher.IEnricher;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.ProbabilisticSignatureScheme;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.RSAssaPSS;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.model.padding.PKCS1;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Gives an RSA signature one shape whatever API it was found in: {@link RSAssaPSS} for PSS and an
 * RSA {@link Signature} for PKCS #1 v1.5, with the signature digest as a direct child.
 *
 * <p>JCA and Bouncy Castle name the scheme. .NET and OpenSSL pass a padding to the signing call
 * instead, so their RSA node is an encryption algorithm with a padding and a sign or verify
 * operation, which a key may hold instead of the algorithm. A PSS padding names the scheme on its
 * own, because PSS only signs. PKCS1 pads encryption as well, so it names a signature only when the
 * algorithm or its key signs or verifies and does nothing else. Without either, the scheme stays
 * unknown.
 */
public final class RSASignatureEnricher implements IEnricher {
    private static final List<Class<? extends INode>> SIGNING = List.of(Sign.class, Verify.class);

    private static final List<Class<? extends INode>> OTHER_USES =
            List.of(Encrypt.class, Decrypt.class, Encapsulate.class, Decapsulate.class);

    @Nonnull
    @Override
    public INode enrich(@Nonnull INode node) {
        if (node instanceof Key key) {
            for (INode child : List.copyOf(key.getChildren().values())) {
                if (child instanceof RSA rsa) {
                    final Algorithm scheme = scheme(rsa, key);
                    if (scheme != null) {
                        key.removeChildOfType(rsa.getKind());
                        key.put(scheme);
                    }
                }
            }
            return key;
        }
        if (node instanceof RSA rsa) {
            final Algorithm scheme = scheme(rsa, null);
            return scheme == null ? rsa : scheme;
        }
        return node;
    }

    /** The scheme the RSA node signs with, or {@code null} if it is not known to sign. */
    @Nullable private static Algorithm scheme(@Nonnull RSA rsa, @Nullable Key key) {
        final Optional<INode> padding = rsa.hasChildOfType(Padding.class);
        final Algorithm scheme;
        if (rsa.is(ProbabilisticSignatureScheme.class)
                || padding.filter(RSASignatureEnricher::isPss).isPresent()) {
            scheme = new RSAssaPSS(rsa.getDetectionContext());
            // RSAssaPSSEnricher adds the RSASSA-PSS OID in place of the RSA one.
            rsa.getChildren().values().stream()
                    .filter(child -> !isPss(child) && !(child instanceof Oid))
                    .forEach(scheme::put);
        } else if (rsa.is(PublicKeyEncryption.class)
                && padding.filter(PKCS1.class::isInstance).isPresent()
                && onlySigns(rsa, key)) {
            scheme = new RSA(Signature.class, rsa);
        } else {
            return null;
        }
        liftDigest(scheme, key);
        return scheme;
    }

    private static boolean onlySigns(@Nonnull INode algorithm, @Nullable Key key) {
        final List<INode> holders = key == null ? List.of(algorithm) : List.of(algorithm, key);
        return holders.stream().anyMatch(holder -> uses(holder, SIGNING))
                && holders.stream().noneMatch(holder -> uses(holder, OTHER_USES));
    }

    private static boolean uses(
            @Nonnull INode holder, @Nonnull List<Class<? extends INode>> operations) {
        return operations.stream().anyMatch(use -> holder.hasChildOfType(use).isPresent());
    }

    /**
     * Moves the digest the sign and verify operations agree on onto the scheme, where every other
     * translator keeps the signature digest.
     */
    private static void liftDigest(@Nonnull Algorithm scheme, @Nullable Key key) {
        if (scheme.hasChildOfType(MessageDigest.class).isPresent()) {
            return;
        }
        final List<INode> holders = key == null ? List.of(scheme) : List.of(scheme, key);
        final List<INode> operations =
                holders.stream()
                        .flatMap(holder -> SIGNING.stream().map(holder::hasChildOfType))
                        .flatMap(Optional::stream)
                        .toList();
        final List<INode> digests =
                operations.stream()
                        .map(operation -> operation.hasChildOfType(MessageDigest.class))
                        .flatMap(Optional::stream)
                        .toList();
        if (digests.isEmpty() || digests.stream().map(INode::asString).distinct().count() > 1) {
            return;
        }
        scheme.put(digests.getFirst());
        operations.forEach(operation -> operation.removeChildOfType(MessageDigest.class));
    }

    private static boolean isPss(@Nonnull INode node) {
        return node.is(Padding.class) && "PSS".equals(node.asString());
    }
}
