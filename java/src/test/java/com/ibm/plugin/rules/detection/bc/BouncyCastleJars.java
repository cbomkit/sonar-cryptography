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
package com.ibm.plugin.rules.detection.bc;

import com.ibm.plugin.TestJars;
import java.io.File;
import java.util.Collection;
import java.util.List;
import javax.annotation.Nonnull;

/**
 * The Bouncy Castle provider releases tests run against. Every release from 1.78.1 to 1.86 is
 * pinned in {@code test-jars.properties} and fetched at build time; see {@link TestJars}.
 */
public final class BouncyCastleJars {

    private BouncyCastleJars() {
        // utility
    }

    /** Releases in order, oldest first. */
    public static final List<String> RELEASES =
            List.of("1.78.1", "1.79", "1.80", "1.81", "1.82", "1.83", "1.84", "1.85", "1.86");

    /** The jar of one release, e.g. {@code release("1.81")}. */
    @Nonnull
    public static Collection<File> release(@Nonnull String version) {
        return List.of(TestJars.jar("bcprov-jdk18on-" + version + ".jar"));
    }

    // Kyber was removed in 1.79 in favour of ML-KEM
    public static final Collection<File> bcprov178Jar = release("1.78.1");
    public static final Collection<File> bcprov180Jar = release("1.80");
    // MAYO and SNOVA were added in 1.81
    public static final Collection<File> bcprov181Jar = release("1.81");
    // the hash-based signer copies under crypto.signers were added in 1.86
    public static final Collection<File> bcprov186Jar = release("1.86");

    /** The release most tests run against. */
    public static final Collection<File> latestJar = bcprov180Jar;
}
