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
package com.ibm.plugin.languages.python;

import com.ibm.plugin.PythonAggregator;
import com.ibm.plugin.languages.ProfileCheckCbom;
import com.ibm.plugin.rules.PythonInventoryRule;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.URI;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.plugins.python.api.PythonFile;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.python.parser.PythonParser;
import org.sonar.python.tree.PythonTreeMaker;

/** The plugin's CBOM for the Python fixture, from the Python analyzer and the inventory rule. */
class PythonProfileCheckCbomTest {

    @BeforeEach
    @AfterEach
    void reset() {
        PythonAggregator.reset();
    }

    @Test
    void writesThePluginCbom() throws Exception {
        // Parse the fixture and run the plugin's inventory check on it, as the Python sensor does.
        InputFile file = ProfileCheckCbom.inputFile("python", "profile_check_fixture.py", "py");
        PythonFile source = new SourceFile(file);
        PythonVisitorContext context =
                new PythonVisitorContext.Builder(
                                new PythonTreeMaker()
                                        .fileInput(PythonParser.create().parse(source.content())),
                                source)
                        .workingDirectory(ProfileCheckCbom.FIXTURES.resolve("python").toFile())
                        .packageName("")
                        .build();
        new PythonInventoryRule().scanFile(context);

        ProfileCheckCbom.write("python", "SHA-256", "AES-256-GCM", "EC-secp384r1");
    }

    private record SourceFile(@Nonnull InputFile file) implements PythonFile {
        @Override
        public String content() {
            try {
                return file.contents();
            } catch (IOException e) {
                throw new UncheckedIOException(e);
            }
        }

        @Override
        public String fileName() {
            return file.filename();
        }

        @Override
        public URI uri() {
            return file.uri();
        }

        @Override
        public String key() {
            return file.key();
        }
    }
}
