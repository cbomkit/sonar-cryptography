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
package com.ibm.plugin.rules.detection.bc.digest;

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/** The provider's {@link java.security.MessageDigest} classes, created without the JCA. */
@LibraryVersions(library = "bcprov", note = "every release")
public final class BcProviderDigests extends DetectionRuleSet<Tree> {

    private static final String PACKAGE = "org.bouncycastle.jcajce.provider.digest.";

    // The $ indicates a nested class
    private static final List<String> DIGESTS =
            List.of(
                    "DSTU7564$Digest256",
                    "DSTU7564$Digest384",
                    "DSTU7564$Digest512",
                    "GOST3411$Digest",
                    "GOST3411$Digest2012_256",
                    "GOST3411$Digest2012_512",
                    "Haraka$Digest256",
                    "Haraka$Digest512",
                    "Keccak$Digest224",
                    "Keccak$Digest256",
                    "Keccak$Digest288",
                    "Keccak$Digest384",
                    "Keccak$Digest512",
                    "MD2$Digest",
                    "MD4$Digest",
                    "MD5$Digest",
                    "RIPEMD128$Digest",
                    "RIPEMD160$Digest",
                    "RIPEMD256$Digest",
                    "RIPEMD320$Digest",
                    "SHA1$Digest",
                    "SHA224$Digest",
                    "SHA256$Digest",
                    "SHA3$Digest224",
                    "SHA3$Digest256",
                    "SHA3$Digest384",
                    "SHA3$Digest512",
                    "SHA3$DigestParallelHash128_256",
                    "SHA3$DigestParallelHash256_512",
                    "SHA3$DigestShake128_256",
                    "SHA3$DigestShake256_512",
                    "SHA3$DigestTupleHash128_256",
                    "SHA3$DigestTupleHash256_512",
                    "SHA384$Digest",
                    "SHA512$Digest",
                    "SHA512$DigestT224",
                    "SHA512$DigestT256",
                    "SM3$Digest",
                    "Skein$Digest_1024_1024",
                    "Skein$Digest_1024_384",
                    "Skein$Digest_1024_512",
                    "Skein$Digest_256_128",
                    "Skein$Digest_256_160",
                    "Skein$Digest_256_224",
                    "Skein$Digest_256_256",
                    "Skein$Digest_512_128",
                    "Skein$Digest_512_160",
                    "Skein$Digest_512_224",
                    "Skein$Digest_512_256",
                    "Skein$Digest_512_384",
                    "Skein$Digest_512_512",
                    "Tiger$Digest",
                    "Whirlpool$Digest");

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return DIGESTS.stream().map(BcProviderDigests::constructor).toList();
    }

    @Nonnull
    private static IDetectionRule<Tree> constructor(@Nonnull String digest) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectTypes(PACKAGE + digest)
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>(digest))
                .withoutParameters()
                .buildForContext(new DigestContext(Map.of("kind", "PROVIDER")))
                .withoutDependingDetectionRules();
    }
}
