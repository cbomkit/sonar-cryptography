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
package org.pqca.scanning.java;

import java.io.File;
import org.junit.jupiter.api.Test;
import org.pqca.indexing.java.JavaIndexService;
import org.pqca.utils.ProfileCheckCbom;

/** The library's CBOM for the Java fixture, for the PKIC profile check. */
class JavaProfileCheckCbomTest {

    @Test
    void writesTheLibraryCbom() throws Exception {
        File directory = ProfileCheckCbom.FIXTURES.resolve("java").toFile();
        JavaScannerService scanner = new JavaScannerService(directory);
        scanner.setRequireBuild(false);
        scanner.setOptions(ProfileCheckCbom.options("java"));
        ProfileCheckCbom.write(
                "java",
                scanner.scan(new JavaIndexService(directory).index(null)),
                "TLSv1.3",
                "AES-GCM",
                "SHA-256",
                "EC-secp384r1");
    }
}
