/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.KeyAgreement;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.MaskGenerationFunction;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.PublicKeyEncryption;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * <h2>{@value #NAME}</h2>
 *
 * <p>
 *
 * <h3>Specification</h3>
 *
 * <ul>
 * </ul>
 *
 * <h3>Other Names and Related Standards</h3>
 *
 * <ul>
 *   *
 * </ul>
 */
public final class RSA extends Algorithm implements KeyAgreement, Signature, PublicKeyEncryption {
    private static final String NAME = "RSA";
    private static final String OID = "1.2.840.113549.1.1.1";
    private static final List<Class<? extends INode>> OAEP_PARAMETERS =
            List.of(MessageDigest.class, MaskGenerationFunction.class);

    /**
     * RSA encryption stores the digest and mask under OAEP, even when a translator supplies them
     * separately or before the padding. The mask keeps its own digest.
     */
    @Override
    public void put(@Nonnull INode child) {
        super.put(child);
        if (child instanceof OAEP || OAEP_PARAMETERS.contains(child.getKind())) {
            normalizeOaepParameters();
        }
    }

    @Nonnull
    @Override
    public Optional<INode> findChildFor(@Nonnull INode candidate) {
        final OAEP padding = oaepFor(candidate.getKind());
        return padding == null ? super.findChildFor(candidate) : padding.findChildFor(candidate);
    }

    @Override
    public void replaceChild(@Nonnull INode candidate) {
        // Explicit replacement selects one alternative. An ordinary put preserves conflicts.
        final OAEP padding = oaepFor(candidate.getKind());
        if (padding == null) {
            put(candidate);
            return;
        }

        // The same padding may be attached to another RSA occurrence.
        copyPaddingForUpdate(padding).put(candidate);
    }

    @Nullable private OAEP oaepFor(@Nonnull Class<? extends INode> kind) {
        return OAEP_PARAMETERS.contains(kind) ? oaepPadding() : null;
    }

    @Nullable private OAEP oaepPadding() {
        return is(PublicKeyEncryption.class) && children.get(Padding.class) instanceof OAEP padding
                ? padding
                : null;
    }

    @Nonnull
    private OAEP copyPaddingForUpdate(@Nonnull OAEP padding) {
        final OAEP copy = new OAEP(padding.getDetectionContext());
        padding.getChildren().values().forEach(copy::put);
        super.put(copy);
        return copy;
    }

    private void normalizeOaepParameters() {
        // A signature digest belongs directly to RSA.
        final OAEP padding = oaepPadding();
        if (padding == null) {
            return;
        }

        // Move only unambiguous parameters. Keep conflicting evidence at its original level.
        OAEP target = padding;
        for (Class<? extends INode> kind : OAEP_PARAMETERS) {
            final INode direct = children.get(kind);
            if (direct == null) {
                continue;
            }
            final INode nested = padding.getChildren().get(kind);
            if (nested != null) {
                if (nested.hasSameStructureAs(direct)) {
                    children.remove(kind);
                }
                continue;
            }

            // Copy the padding only once when both parameters arrive before it.
            if (target == padding) {
                target = copyPaddingForUpdate(padding);
            }
            target.put(direct);
            children.remove(kind);
        }
    }

    @Override
    public @Nonnull String asString() {
        if (this.is(Signature.class)) {
            // A plain RSA signature (not RSA-PSS, which is RSAssaPSS) is PKCS#1 v1.5.
            final StringBuilder sb = new StringBuilder(this.name).append("-PKCS1-1.5");
            this.hasChildOfType(MessageDigest.class)
                    .ifPresent(node -> sb.append("-").append(node.asString()));
            this.hasChildOfType(KeyLength.class)
                    .ifPresent(node -> sb.append("-").append(node.asString()));
            return sb.toString();
        } else if (this.is(PublicKeyEncryption.class)) {
            if (hasChildOfType(Padding.class).orElse(null) instanceof OAEP oaep) {
                final StringBuilder sb = new StringBuilder(name).append("-OAEP");
                oaep.hasChildOfType(MessageDigest.class)
                        .ifPresent(digest -> sb.append('-').append(digest.asString()));
                oaep.hasChildOfType(MaskGenerationFunction.class)
                        .ifPresent(mask -> sb.append('-').append(mask.asString()));
                hasChildOfType(KeyLength.class)
                        .ifPresent(length -> sb.append('-').append(length.asString()));
                return sb.toString();
            }
            return composeName(true, false, false);
        }
        return this.name;
    }

    public RSA(@Nonnull DetectionLocation detectionLocation) {
        super(NAME, PublicKeyEncryption.class, detectionLocation);
        this.put(new Oid(OID, detectionLocation));
    }

    public RSA(int keyLength, @Nonnull DetectionLocation detectionLocation) {
        super(NAME, PublicKeyEncryption.class, detectionLocation);
        this.put(new KeyLength(keyLength, detectionLocation));
        this.put(new Oid(OID, detectionLocation));
    }

    public RSA(
            @Nonnull final Class<? extends IPrimitive> asKind,
            @Nonnull DetectionLocation detectionLocation) {
        super(NAME, asKind, detectionLocation);
        this.put(new Oid(OID, detectionLocation));
    }

    public RSA(@Nonnull final Class<? extends IPrimitive> asKind, @Nonnull RSA rsa) {
        super(rsa, asKind);
        normalizeOaepParameters();
    }
}
