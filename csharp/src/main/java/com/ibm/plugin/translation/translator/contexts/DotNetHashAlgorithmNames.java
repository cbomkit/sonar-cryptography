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
package com.ibm.plugin.translation.translator.contexts;

import com.ibm.engine.language.csharp.CSharpDetectionEngine;
import com.ibm.engine.language.csharp.tree.CSharpLiteralTree;
import com.ibm.engine.language.csharp.tree.CSharpMemberAccessTree;
import com.ibm.engine.language.csharp.tree.CSharpMethodInvocationTree;
import com.ibm.engine.language.csharp.tree.CSharpTree;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.algorithms.MD5;
import com.ibm.mapper.model.algorithms.SHA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.algorithms.SHA3;
import com.ibm.mapper.model.algorithms.shake.SHAKE;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * Maps a {@code System.Security.Cryptography.HashAlgorithmName} to a mapper digest node.
 *
 * <p>{@code HashAlgorithmName} is a struct whose static properties carry the hash identity for a
 * large part of the namespace: the signing and verification methods of {@code RSA}, {@code ECDsa}
 * and {@code DSA}, the PBKDF2 entry points, {@code HKDF}, {@code SP800108HmacCounterKdf} and {@code
 * IncrementalHash.CreateHMAC} all take one. Every one of those call sites needs the same string to
 * node translation, so it lives here once instead of being restated per context translator.
 *
 * <p>The accepted spellings are the member names of {@code HashAlgorithmName} as the detection
 * engine resolves them, which for {@code HashAlgorithmName.SHA256} is the bare member name {@code
 * "SHA256"}. The {@code Name} property of the struct carries the same spelling as a string, so a
 * call site that passes {@code new HashAlgorithmName("SHA256")} resolves identically. An
 * unrecognized name yields an empty result rather than a guessed digest.
 *
 * <p>{@code MD5} and {@code SHA1} are included because they appear in real code and their presence
 * is precisely what a bill of materials needs to record.
 */
public final class DotNetHashAlgorithmNames {

    private DotNetHashAlgorithmNames() {
        // utility
    }

    /** Resolve the digest OID supplied to SignPreHash or VerifyPreHash, including a name lookup. */
    @Nonnull
    static Optional<INode> parseOid(@Nonnull CSharpTree oid, @Nonnull DetectionLocation location) {
        if (oid instanceof CSharpLiteralTree literal
                && literal.getKind() == CSharpLiteralTree.Kind.STRING) {
            return parseOid(literal.getValue(), location);
        }
        if (oid instanceof CSharpMethodInvocationTree call
                && "CryptoConfig".equals(call.getObjectTypeName())
                && "MapNameToOID".equals(call.getMethodName())
                && call.getArguments().size() == 1) {
            final CSharpTree name =
                    CSharpDetectionEngine.resolveExpression(call.getArguments().getFirst().value());
            if (name instanceof CSharpLiteralTree literal
                    && literal.getKind() == CSharpLiteralTree.Kind.STRING) {
                return parseAsNode(literal.getValue(), location);
            }
            if (name instanceof CSharpMemberAccessTree member
                    && "Name".equals(member.getMemberName())
                    && member.getQualifier().startsWith("HashAlgorithmName.")) {
                return parseAsNode(
                        member.getQualifier().substring("HashAlgorithmName.".length()), location);
            }
        }
        return Optional.empty();
    }

    @Nonnull
    private static Optional<INode> parseOid(
            @Nonnull String oid, @Nonnull DetectionLocation location) {
        return switch (oid) {
            case "1.2.840.113549.2.5" -> Optional.of(new MD5(location));
            case "1.3.14.3.2.26" -> Optional.of(new SHA(location));
            case "2.16.840.1.101.3.4.2.1" -> Optional.of(new SHA2(256, location));
            case "2.16.840.1.101.3.4.2.2" -> Optional.of(new SHA2(384, location));
            case "2.16.840.1.101.3.4.2.3" -> Optional.of(new SHA2(512, location));
            case "2.16.840.1.101.3.4.2.4" -> Optional.of(new SHA2(224, location));
            case "2.16.840.1.101.3.4.2.5" ->
                    Optional.of(new SHA2(224, new SHA2(512, location), location));
            case "2.16.840.1.101.3.4.2.6" ->
                    Optional.of(new SHA2(256, new SHA2(512, location), location));
            case "2.16.840.1.101.3.4.2.7" -> Optional.of(new SHA3(224, location));
            case "2.16.840.1.101.3.4.2.8" -> Optional.of(new SHA3(256, location));
            case "2.16.840.1.101.3.4.2.9" -> Optional.of(new SHA3(384, location));
            case "2.16.840.1.101.3.4.2.10" -> Optional.of(new SHA3(512, location));
            case "2.16.840.1.101.3.4.2.11" -> Optional.of(new SHAKE(128, location));
            case "2.16.840.1.101.3.4.2.12" -> Optional.of(new SHAKE(256, location));
            default -> Optional.empty();
        };
    }

    /** Returns the digest a {@code HashAlgorithmName} member name denotes, if it is a known one. */
    @Nonnull
    public static Optional<MessageDigest> parse(
            @Nonnull String hashAlgorithmName, @Nonnull DetectionLocation detectionLocation) {
        return switch (hashAlgorithmName.toUpperCase().trim()) {
            case "MD5" -> Optional.of(new MD5(detectionLocation));
            case "SHA1", "SHA-1" -> Optional.of(new SHA(detectionLocation));
            case "SHA256", "SHA-256" -> Optional.of(new SHA2(256, detectionLocation));
            case "SHA384", "SHA-384" -> Optional.of(new SHA2(384, detectionLocation));
            case "SHA512", "SHA-512" -> Optional.of(new SHA2(512, detectionLocation));
            case "SHA3_256", "SHA3-256" -> Optional.of(new SHA3(256, detectionLocation));
            case "SHA3_384", "SHA3-384" -> Optional.of(new SHA3(384, detectionLocation));
            case "SHA3_512", "SHA3-512" -> Optional.of(new SHA3(512, detectionLocation));
            default -> Optional.empty();
        };
    }

    /** Same as {@link #parse}, widened to {@link INode} for use in context translators. */
    @Nonnull
    public static Optional<INode> parseAsNode(
            @Nonnull String hashAlgorithmName, @Nonnull DetectionLocation detectionLocation) {
        return parse(hashAlgorithmName, detectionLocation).map(INode.class::cast);
    }
}
