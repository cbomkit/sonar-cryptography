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
package org.pqca.utils;

import static org.assertj.core.api.Assertions.assertThat;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.PackageURL;
import com.ibm.output.cyclondx.CBOMOptions;
import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.ScanResultDTO;

/**
 * Writes the library's CBOMs for the PKIC profile check ({@code
 * .github/workflows/pkic-profile-check.yml}). A language test runs its scanner service on its
 * fixture in {@code src/test/files/pkic/}, with the {@link #options} CBOMkit sets before a scan;
 * this finishes the CBOM as CBOMkit does: {@link CBOM#addMetadata} adds the repository, and {@link
 * CBOM#write} serializes it.
 */
public final class ProfileCheckCbom {

    /** One fixture per language, the same as the plugin's. */
    public static final Path FIXTURES = Path.of("src", "test", "files", "pkic");

    private static final Path OUTPUT = Path.of("target", "profile-check");
    private static final String GIT_URL = "https://github.com/cbomkit/sonar-cryptography";
    private static final String COMMIT = "0000000000000000000000000000000000000000";
    private static final String PURL = "pkg:github/cbomkit/sonar-cryptography@" + COMMIT;

    private ProfileCheckCbom() {
        // utility
    }

    /** The options CBOMkit sets on a scanner: the package URL of the code it scans. */
    @Nonnull
    public static CBOMOptions options(@Nonnull String language) throws Exception {
        return CBOMOptions.builder().subject(new PackageURL(PURL + "#" + language)).build();
    }

    /** Writes the scan's CBOM and checks that it is valid CycloneDX 1.6 holding the assets. */
    public static void write(
            @Nonnull String language,
            @Nonnull ScanResultDTO result,
            @Nonnull String... expectedAssets)
            throws Exception {
        // Finish the CBOM with the repository metadata CBOMkit supplies.
        CBOM cbom = result.cbom();
        assertThat(cbom).isNotNull();
        cbom.addMetadata(GIT_URL, "main", COMMIT, language);
        Files.createDirectories(OUTPUT);
        Path file = OUTPUT.resolve("lib-" + language + ".cdx.json");
        cbom.write(file.toString());

        // The profile check evaluates valid CycloneDX 1.6 documents that hold the fixture's assets.
        String serialized = Files.readString(file);
        assertThat(new JsonParser().validate(serialized, Version.VERSION_16)).isEmpty();
        JsonNode document = new ObjectMapper().readTree(serialized);
        assertThat(document.path("specVersion").asText()).isEqualTo("1.6");
        assertThat(document.path("components").findValuesAsText("name")).contains(expectedAssets);
        assertThat(document.at("/metadata/component/purl").asText())
                .isEqualTo(PURL + "#" + language);
        assertThat(document.at("/metadata/lifecycles/0/phase").asText()).isEqualTo("build");
    }
}
