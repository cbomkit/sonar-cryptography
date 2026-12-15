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
package org.pqca.scanning;

import java.io.File;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.ProjectModule;
import org.pqca.indexing.python.PythonIndexService;
import org.pqca.scanning.python.PythonScannerService;
import org.pqca.utils.AssertableCBOM;
import org.pqca.utils.RequiresLanguages;

/** One library setting serves the scanners of every language. */
@RequiresLanguages({Language.JAVA, Language.PYTHON})
class LibrarySettingAcrossLanguagesTest {
    private static final File PYCA = new File("src/test/files/python/pyca");

    @Test
    void appliesTheLibrariesOfAnotherLanguageToPythonRules() throws ClientDisconnected {
        final List<ProjectModule> modules = new PythonIndexService(PYCA).index(null);

        // bcprov is declared by Java rule sets only, so pyca's rules do not run for it alone.
        final PythonScannerService javaOnly = new PythonScannerService(PYCA);
        javaOnly.setLibraries("bcprov@1.81");
        new AssertableCBOM(javaOnly.scan(modules).cbom()).hasNumberOfDetections(0);

        // Listing pyca as well runs them.
        final PythonScannerService both = new PythonScannerService(PYCA);
        both.setLibraries("bcprov@1.81,cryptography@44.0.0");
        new AssertableCBOM(both.scan(modules).cbom()).hasNumberOfDetections(5);
    }
}
