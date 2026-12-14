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
package com.ibm.plugin.rules.detection.version;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/**
 * Keeps {@code dotnet-ref.properties} and the fetch in {@code csharp/pom.xml} in step: a package
 * fetched but not pinned fails the build, and one pinned but not fetched would fail the range test,
 * so the two must list the same packages.
 */
class DotNetRefManifestTest {

    private static final Pattern FETCH =
            Pattern.compile("<nupkg package=\"([^\"]+)\" version=\"([^\"]+)\"/>");
    private static final Pattern SHA256 = Pattern.compile("[0-9a-f]{64}");

    @Test
    void pomFetchesExactlyThePinnedPackages() throws IOException {
        final Set<String> fetched = new TreeSet<>();
        final Matcher matcher = FETCH.matcher(Files.readString(Path.of("pom.xml")));
        while (matcher.find()) {
            final String file = matcher.group(1) + "." + matcher.group(2) + ".nupkg";
            assertThat(fetched.add(file)).as("fetched twice: %s", file).isTrue();
        }
        assertThat(fetched)
                .isNotEmpty()
                .containsExactlyInAnyOrderElementsOf(pins().stringPropertyNames());
    }

    @Test
    void everyPinIsASha256() throws IOException {
        final Properties pins = pins();
        pins.stringPropertyNames()
                .forEach(file -> assertThat(pins.getProperty(file)).as(file).matches(SHA256));
    }

    private static Properties pins() throws IOException {
        final Properties pins = new Properties();
        try (InputStream in =
                DotNetRefManifestTest.class.getResourceAsStream("/dotnet-ref.properties")) {
            pins.load(in);
        }
        return pins;
    }
}
