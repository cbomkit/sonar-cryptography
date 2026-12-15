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
package org.pqca.scanning.go;

import java.io.File;
import java.nio.file.Files;
import org.junit.jupiter.api.Test;
import org.pqca.indexing.go.GoIndexService;
import org.pqca.utils.ProfileCheckCbom;

/** The library's CBOM for the Go fixture, for the PKIC profile check. */
class GoProfileCheckCbomTest {

    @Test
    void writesTheLibraryCbom() throws Exception {
        File directory = ProfileCheckCbom.FIXTURES.resolve("go").toFile();
        try {
            GoScannerService scanner = new GoScannerService(directory);
            scanner.setOptions(ProfileCheckCbom.options("go"));
            ProfileCheckCbom.write(
                    "go",
                    scanner.scan(new GoIndexService(directory).index(null)),
                    "TLSv1.3",
                    "AES-GCM",
                    "SHA-256");
        } finally {
            // The converter may record the module's checksums next to the fixture.
            Files.deleteIfExists(directory.toPath().resolve("go.sum"));
        }
    }
}
