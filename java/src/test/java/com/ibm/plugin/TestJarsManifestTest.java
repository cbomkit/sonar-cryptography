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

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Keeps {@code test-jars.properties} and the fetch in {@code java/pom.xml} in step: a jar fetched
 * but not pinned fails the build, and a jar pinned but not fetched would fail its tests, so the two
 * must list the same files.
 */
class TestJarsManifestTest {

    private static final Pattern FETCH =
            Pattern.compile("<test-jar\\b[^>]*?artifact=\"([^\"]+)\"[^>]*?version=\"([^\"]+)\"");
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    @Test
    void pomFetchesExactlyThePinnedJars() throws IOException {
        final String pom = Files.readString(Path.of("pom.xml"));
        final Set<String> fetched = new TreeSet<>();
        final Matcher matcher = FETCH.matcher(pom);
        while (matcher.find()) {
            assertThat(fetched.add(matcher.group(1) + "-" + matcher.group(2) + ".jar"))
                    .as("fetched twice: %s-%s", matcher.group(1), matcher.group(2))
                    .isTrue();
        }
        assertThat(fetched).isNotEmpty();
        assertThat(fetched).containsExactlyInAnyOrderElementsOf(TestJars.manifest().keySet());
    }

    @Test
    void everyPinIsASha256() {
        TestJars.manifest()
                .forEach((jar, digest) ->
                        assertThat(digest).as("SHA-256 of %s", jar).matches(SHA256));
    }

    @Test
    void everyPinnedJarIsPresentAndMatches() {
        TestJars.manifest().keySet().forEach(jar -> assertThat(TestJars.jar(jar)).isFile());
    }
}
