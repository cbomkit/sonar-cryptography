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
package com.ibm.plugin;

import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collections;
import java.util.HexFormat;
import java.util.Map;
import java.util.Properties;
import java.util.TreeMap;
import java.util.concurrent.ConcurrentHashMap;
import javax.annotation.Nonnull;

/**
 * The third-party jars tests put on the analyzer's classpath.
 *
 * <p>None is checked in. Each is pinned by SHA-256 in {@code test-jars.properties}, which {@code
 * java/pom.xml} reads to fetch it into the local Maven repository and copy it into {@code
 * target/test-jars}. The fetch fails the build when a jar cannot be obtained, so by the time tests
 * run every jar is there; {@link #jar(String)} checks the digest once more, so a jar replaced after
 * the fetch is not used as if it were the pinned one.
 */
public final class TestJars {

    private static final String MANIFEST = "/test-jars.properties";
    private static final File DIRECTORY = new File("target/test-jars");

    private static final Map<String, String> DIGESTS = loadManifest();
    private static final Map<String, Boolean> VERIFIED = new ConcurrentHashMap<>();

    private TestJars() {
        // utility
    }

    /**
     * Returns the pinned jar with this file name, e.g. {@code bcprov-jdk18on-1.81.jar}.
     *
     * @throws IllegalArgumentException if the manifest does not pin it
     * @throws IllegalStateException if it is missing or does not match its digest
     */
    @Nonnull
    public static File jar(@Nonnull String fileName) {
        final String expected = DIGESTS.get(fileName);
        if (expected == null) {
            throw new IllegalArgumentException(
                    fileName + " is not pinned in src/test/resources" + MANIFEST);
        }
        final File jar = new File(DIRECTORY, fileName);
        if (!VERIFIED.computeIfAbsent(fileName, name -> expected.equals(sha256(jar)))) {
            VERIFIED.remove(fileName);
            throw new IllegalStateException(
                    jar
                            + " is missing or does not match its SHA-256 in"
                            + " src/test/resources"
                            + MANIFEST
                            + "; run `mvn -pl java generate-test-resources` to fetch it");
        }
        return jar;
    }

    /** Every pinned jar, by file name. */
    @Nonnull
    public static Map<String, String> manifest() {
        return DIGESTS;
    }

    @Nonnull
    private static Map<String, String> loadManifest() {
        final Properties properties = new Properties();
        try (InputStream in = TestJars.class.getResourceAsStream(MANIFEST)) {
            if (in == null) {
                throw new IllegalStateException(MANIFEST + " is not on the test classpath");
            }
            properties.load(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        final Map<String, String> digests = new TreeMap<>();
        properties.forEach((name, digest) -> digests.put((String) name, (String) digest));
        return Collections.unmodifiableMap(digests);
    }

    @Nonnull
    private static String sha256(@Nonnull File file) {
        if (!file.isFile()) {
            return "";
        }
        try {
            final MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return HexFormat.of().formatHex(digest.digest(Files.readAllBytes(file.toPath())));
        } catch (IOException | NoSuchAlgorithmException e) {
            return "";
        }
    }
}
