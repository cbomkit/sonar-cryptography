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
package com.ibm.plugin.languages;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.plugin.Constants;
import com.ibm.plugin.OutputFileJob;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.sonar.api.CoreProperties;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.batch.postjob.PostJobContext;
import org.sonar.api.config.internal.MapSettings;

/**
 * Writes the CBOM a SonarQube analysis of a fixture in {@code src/test/files/pkic/} produces, for
 * the PKIC profile check ({@code .github/workflows/pkic-profile-check.yml}). A language test feeds
 * the fixture to the analyzer the plugin registers its checks with; the findings then reach the
 * CBOM through the plugin's own {@link OutputFileJob}, the post-job SonarQube runs at the end of
 * the analysis.
 */
public final class ProfileCheckCbom {

    /** One fixture per language, the same as the library's. */
    public static final Path FIXTURES = Path.of("src", "test", "files", "pkic");

    private static final Path OUTPUT = Path.of("target", "profile-check");
    private static final String PROJECT_KEY = "profile-check";
    private static final String PROJECT_VERSION = "1.0.0";

    private ProfileCheckCbom() {
        // utility
    }

    /**
     * The fixture in {@code fixtures/<folder>/} as an analyzer input file of the given SonarQube
     * language, with its path as SonarQube gives it.
     */
    @Nonnull
    public static InputFile inputFile(
            @Nonnull String folder, @Nonnull String fileName, @Nonnull String language)
            throws IOException {
        Path path = FIXTURES.resolve(folder).resolve(fileName);
        // The sensor sees only its module. The post-job receives the whole project's filesystem.
        return TestInputFileBuilder.create("profile-check", fileName)
                .setModuleBaseDir(FIXTURES.resolve(folder))
                .setContents(Files.readString(path, StandardCharsets.UTF_8))
                .setCharset(StandardCharsets.UTF_8)
                .setLanguage(language)
                .setType(InputFile.Type.MAIN)
                .build();
    }

    /**
     * Runs the plugin's post-job, which writes the CBOM from every scanner's findings and resets
     * them, and returns the document after checking that it holds the expected assets. The analysis
     * names the project as a scanner run does, so the CBOM states its subject.
     */
    @Nonnull
    public static JsonNode write(@Nonnull String language, @Nonnull String... expectedAssets)
            throws IOException {
        Files.createDirectories(OUTPUT);
        Path file = OUTPUT.resolve("plugin-" + language + ".cdx.json");
        Files.deleteIfExists(file);
        String baseName = file.toString().substring(0, file.toString().length() - ".json".length());
        MapSettings settings =
                new MapSettings()
                        .setProperty(Constants.CBOM_OUTPUT_NAME, baseName)
                        .setProperty(CoreProperties.PROJECT_KEY_PROPERTY, PROJECT_KEY)
                        .setProperty(CoreProperties.PROJECT_VERSION_PROPERTY, PROJECT_VERSION);
        PostJobContext context = settings::asConfig;
        new OutputFileJob(SensorContextTester.create(FIXTURES).fileSystem()).execute(context);

        // The profile check evaluates valid CycloneDX documents that hold the fixture's assets.
        assertThat(file).as("CBOM written by the plugin for %s", language).exists();
        Version version = CBOMOptions.DEFAULT.specVersion();
        String serialized = Files.readString(file);
        assertThat(new JsonParser().validate(serialized, version)).isEmpty();
        JsonNode document = new ObjectMapper().readTree(serialized);
        assertThat(document.path("specVersion").asText()).isEqualTo(version.getVersionString());
        List<String> names = document.path("components").findValuesAsText("name");
        assertThat(names).contains(expectedAssets);
        assertThat(document.at("/metadata/component/purl").asText())
                .isEqualTo("pkg:generic/" + PROJECT_KEY + "@" + PROJECT_VERSION);
        // The project-level report includes the module even when the sensor runs inside it.
        assertThat(document.path("components").findValuesAsText("location"))
                .isNotEmpty()
                .allSatisfy(location -> assertThat(location).startsWith(language + "/"));
        return document;
    }
}
