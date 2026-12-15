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
package com.ibm.plugin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.ContextualEvidence;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.utils.DetectionLocation;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import java.io.File;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.sonar.api.CoreProperties;
import org.sonar.api.batch.postjob.PostJobContext;
import org.sonar.api.config.Configuration;
import org.sonar.api.config.internal.MapSettings;
import org.sonar.api.utils.MessageException;

class OutputFileJobTest {

    @TempDir Path tempDir;
    private final List<INode> findings = new ArrayList<>();

    @Test
    void noCbomFileWrittenWhenAggregatorsAreEmpty() throws Exception {
        String cbomBaseName = tempDir.resolve("cbom").toAbsolutePath().toString();

        Configuration config = mock(Configuration.class);
        when(config.get(Constants.CBOM_OUTPUT_NAME)).thenReturn(Optional.of(cbomBaseName));

        PostJobContext context = mock(PostJobContext.class);
        when(context.config()).thenReturn(config);

        OutputFileJob job = jobWithScanner();
        job.execute(context);

        File expectedCbomFile = new File(cbomBaseName + ".json");
        assertThat(expectedCbomFile)
                .as("CBOM file must not be written when no cryptographic assets were detected")
                .doesNotExist();
    }

    @Test
    void keepsModulePrefixesAndAbsolutePathsOutsideTheProject() throws Exception {
        Path outside = tempDir.resolveSibling("outside").resolve("Hash.java");
        for (Path file :
                List.of(
                        tempDir.resolve("first/src/Hash.java"),
                        tempDir.resolve("second/src/Hash.java"),
                        outside)) {
            findings.add(new AES(new DetectionLocation(file.toString(), 5, 0, List.of(), "jdk")));
        }
        var settings =
                new MapSettings()
                        .setProperty(
                                Constants.CBOM_OUTPUT_NAME, tempDir.resolve("report").toString());
        jobWithScanner().execute(settings::asConfig);

        JsonNode report = new ObjectMapper().readTree(tempDir.resolve("report.json").toFile());
        assertThat(report.path("components").findValuesAsText("location"))
                .containsExactlyInAnyOrder(
                        "first/src/Hash.java",
                        "second/src/Hash.java",
                        outside.toString().replace(File.separatorChar, '/'));
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(booleans = {false, true})
    void behaviorAnnotationsRequireExplicitOptIn(Boolean enabled) throws Exception {
        // Seed crypto and auth evidence to exercise both behavior sources in the saved CBOM.
        DetectionLocation location = new DetectionLocation("Test.java", 1, 0, List.of(), "test");
        findings.addAll(List.of(new AES(location), new ContextualEvidence("JWT", location)));
        Path cbomFile = tempDir.resolve("cbom.json");
        Configuration config = mock(Configuration.class);
        when(config.get(Constants.CBOM_OUTPUT_NAME))
                .thenReturn(Optional.of(tempDir.resolve("cbom").toString()));
        when(config.getBoolean(Constants.BEHAVIORS_ENABLED))
                .thenReturn(Optional.ofNullable(enabled));
        PostJobContext context = mock(PostJobContext.class);
        when(context.config()).thenReturn(config);

        // Generate the actual output through the SonarQube post-job configuration path.
        jobWithScanner().execute(context);
        assertThat(findings).isEmpty();

        // The inventory is always present; experimental annotations require an explicit true.
        ObjectMapper json = new ObjectMapper();
        JsonNode document = json.readTree(cbomFile.toFile());
        assertThat(document.path("components").findValuesAsText("name")).containsExactly("AES");
        assertThat(document.path("components").findValuesAsText("location"))
                .containsExactly("Test.java");
        JsonNode properties = document.at("/metadata/component/properties");
        if (Boolean.TRUE.equals(enabled)) {
            assertThat(properties.findValuesAsText("name")).containsExactly("cbomkit:behaviors");
            JsonNode behaviors = json.readTree(properties.get(0).path("value").asText());
            assertThat(behaviors.path("instances").findValuesAsText("behavior"))
                    .contains(
                            "security:cryptography:encryptsData",
                            "security:cryptography:authenticates",
                            "security:cryptography:validatesToken");
        } else {
            assertThat(document.at("/metadata/component").isMissingNode()).isTrue();
        }
    }

    @Test
    void subjectIsTheConfiguredPackageUrl() {
        // An explicit package URL wins over the project's key and version.
        MapSettings settings =
                new MapSettings()
                        .setProperty(Constants.CBOM_PURL, " pkg:maven/com.example/checkout@1.4.0 ")
                        .setProperty(CoreProperties.PROJECT_KEY_PROPERTY, "checkout")
                        .setProperty(CoreProperties.PROJECT_VERSION_PROPERTY, "9.9");

        assertThat(OutputFileJob.subject(settings.asConfig()))
                .extracting(PackageURL::canonicalize)
                .isEqualTo("pkg:maven/com.example/checkout@1.4.0");
    }

    @Test
    void subjectFallsBackToTheProjectKeyAndVersion() {
        MapSettings settings =
                new MapSettings()
                        .setProperty(CoreProperties.PROJECT_KEY_PROPERTY, "com.example:checkout")
                        .setProperty(CoreProperties.PROJECT_VERSION_PROPERTY, "1.4.0");
        assertThat(OutputFileJob.subject(settings.asConfig()))
                .extracting(PackageURL::canonicalize)
                .isEqualTo("pkg:generic/com.example%3Acheckout@1.4.0");

        // Without a version the subject is still identified, but not as any one release.
        MapSettings unversioned =
                new MapSettings().setProperty(CoreProperties.PROJECT_KEY_PROPERTY, "checkout");
        assertThat(OutputFileJob.subject(unversioned.asConfig()))
                .extracting(PackageURL::canonicalize)
                .isEqualTo("pkg:generic/checkout");
        unversioned.setProperty(CoreProperties.PROJECT_VERSION_PROPERTY, "not provided");
        assertThat(OutputFileJob.subject(unversioned.asConfig()))
                .extracting(PackageURL::canonicalize)
                .isEqualTo("pkg:generic/checkout");
    }

    @Test
    void noSubjectWithoutAPackageUrlOrProjectKey() {
        // Nothing identifies the software, so the CBOM must not name a guessed subject.
        assertThat(OutputFileJob.subject(new MapSettings().asConfig())).isNull();
        MapSettings blank =
                new MapSettings()
                        .setProperty(Constants.CBOM_PURL, " ")
                        .setProperty(CoreProperties.PROJECT_KEY_PROPERTY, " ")
                        .setProperty(CoreProperties.PROJECT_VERSION_PROPERTY, "1.4.0");
        assertThat(OutputFileJob.subject(blank.asConfig())).isNull();
    }

    @Test
    void invalidPackageUrlFailsTheAnalysis() {
        MapSettings settings =
                new MapSettings()
                        .setProperty(Constants.CBOM_PURL, "checkout@1.4.0")
                        .setProperty(CoreProperties.PROJECT_KEY_PROPERTY, "checkout");

        assertThatThrownBy(() -> OutputFileJob.subject(settings.asConfig()))
                .isInstanceOf(MessageException.class)
                .hasMessageStartingWith("Invalid value for " + Constants.CBOM_PURL + ": ");
    }

    @Test
    void invalidPackageUrlStillReleasesTheFindings() {
        DetectionLocation location = new DetectionLocation("Test.java", 1, 0, List.of(), "test");
        findings.add(new AES(location));
        MapSettings settings =
                new MapSettings()
                        .setProperty(Constants.CBOM_OUTPUT_NAME, tempDir.resolve("cbom").toString())
                        .setProperty(Constants.CBOM_PURL, "checkout@1.4.0");
        PostJobContext context = settings::asConfig;

        // The analysis fails without a CBOM, and its findings do not reach the next analysis.
        assertThatThrownBy(() -> jobWithScanner().execute(context))
                .isInstanceOf(MessageException.class);
        assertThat(tempDir.resolve("cbom.json")).doesNotExist();
        assertThat(findings).isEmpty();
    }

    @Test
    void canPinCycloneDx16ForThisAnalysis() throws Exception {
        findings.add(new AES(new DetectionLocation("Test.java", 1, 0)));
        MapSettings settings =
                new MapSettings()
                        .setProperty(Constants.CBOM_OUTPUT_NAME, tempDir.resolve("cbom").toString())
                        .setProperty(Constants.CBOM_SPEC_VERSION, "1.6");
        jobWithScanner().execute(settings::asConfig);

        JsonNode report = new ObjectMapper().readTree(tempDir.resolve("cbom.json").toFile());
        assertThat(report.required("specVersion").asText()).isEqualTo("1.6");
        assertThat(report.findValues("algorithmFamily")).isEmpty();
    }

    @Test
    void unsupportedSpecVersionFailsAndReleasesFindings() {
        findings.add(new AES(new DetectionLocation("Test.java", 1, 0)));
        MapSettings settings =
                new MapSettings()
                        .setProperty(Constants.CBOM_OUTPUT_NAME, tempDir.resolve("cbom").toString())
                        .setProperty(Constants.CBOM_SPEC_VERSION, "1.5");
        assertThatThrownBy(() -> jobWithScanner().execute(settings::asConfig))
                .isInstanceOf(MessageException.class)
                .hasMessageContaining(Constants.CBOM_SPEC_VERSION)
                .hasMessageContaining("1.5")
                .hasMessageContaining("Expected one of 1.6, 1.7.");
        assertThat(findings).isEmpty();
        assertThat(tempDir.resolve("cbom.json")).doesNotExist();
    }

    @Test
    void savedCbomStatesItsSubjectStageAndCoverage() throws Exception {
        DetectionLocation location = new DetectionLocation("Test.java", 1, 0, List.of(), "test");
        findings.add(new AES(location));
        MapSettings settings =
                new MapSettings()
                        .setProperty(Constants.CBOM_OUTPUT_NAME, tempDir.resolve("cbom").toString())
                        .setProperty(CoreProperties.PROJECT_KEY_PROPERTY, "checkout")
                        .setProperty(CoreProperties.PROJECT_VERSION_PROPERTY, "1.4.0");
        PostJobContext context = settings::asConfig;

        jobWithScanner().execute(context);

        // The PKIC profiles read the subject, stage and coverage from these fields (P3 to P6).
        JsonNode document = new ObjectMapper().readTree(tempDir.resolve("cbom.json").toFile());
        assertThat(document.required("specVersion").asText()).isEqualTo("1.7");
        assertThat(document.findValuesAsText("algorithmFamily")).containsExactly("AES");
        assertThat(document.at("/metadata/component/name").asText()).isEqualTo("checkout");
        assertThat(document.at("/metadata/component/version").asText()).isEqualTo("1.4.0");
        assertThat(document.at("/metadata/component/purl").asText())
                .isEqualTo("pkg:generic/checkout@1.4.0");
        assertThat(document.at("/metadata/component/properties/0/name").asText())
                .isEqualTo("pkic:profile:subjectType");
        assertThat(document.at("/metadata/component/properties/0/value").asText())
                .isEqualTo("product");
        assertThat(document.at("/metadata/lifecycles/0/phase").asText()).isEqualTo("build");
        assertThat(document.at("/compositions/0/aggregate").asText()).isEqualTo("incomplete");
    }

    @Nonnull
    private OutputFileJob jobWithScanner() {
        ScannerRegistration scanner =
                new ScannerRegistration(
                        List.of(), () -> findings, findings::clear, Optional::empty, () -> {});
        return new OutputFileJob(
                SensorContextTester.create(tempDir).fileSystem(),
                List.of(new LanguageRegistration(List.of(), () -> Optional.of(scanner))));
    }
}
