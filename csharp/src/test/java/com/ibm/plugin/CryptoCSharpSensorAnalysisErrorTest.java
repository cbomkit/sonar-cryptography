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
import static org.mockito.Mockito.*;

import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.plugin.rules.CSharpInventoryRule;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sonar.api.batch.fs.InputFile;

class CryptoCSharpSensorAnalysisErrorTest {
    private static final String GOOD = "class Good { void M() { var x = 1; } }";

    @TempDir Path projectDir;

    @Test
    void reportsSyntaxErrors() {
        SensorContextTester context = SensorContextTester.create(projectDir);
        add(context, file("Good.cs", GOOD));
        add(context, file("Broken.cs", "class Broken { void M() { var x = ; } } }}} ((("));

        execute(context, new CSharpInventoryRule());

        assertSingleError(context, "Broken.cs", "syntax error");
    }

    @Test
    void acceptsAFileThatOneConditionalBranchMakesValid() {
        SensorContextTester context = SensorContextTester.create(projectDir);
        add(
                context,
                file(
                        "Split.cs",
                        """
                        #if NET8_0
                        class Split { void M() {
                        #else
                        class Split { void N() {
                        #endif
                            var x = 1;
                        } }
                        """));

        execute(context, new CSharpInventoryRule());

        assertThat(context.allAnalysisErrors()).isEmpty();
    }

    @Test
    void reportsUnreadableFiles() throws IOException {
        SensorContextTester context = SensorContextTester.create(projectDir);
        InputFile unreadable = spy(file("Unreadable.cs", GOOD));
        doThrow(new IOException("denied")).when(unreadable).contents();
        add(context, unreadable);

        execute(context, new CSharpInventoryRule());

        assertSingleError(context, "Unreadable.cs", "Unable to read file: denied");
    }

    @Test
    void reportsFilesTheParserCrashesOn() throws IOException {
        SensorContextTester context = SensorContextTester.create(projectDir);
        InputFile crashing = spy(file("Crashing.cs", GOOD));
        // No known source crashes the parser, so make it fail on missing text.
        doReturn(null).when(crashing).contents();
        add(context, crashing);

        execute(context, new CSharpInventoryRule());

        assertSingleError(context, "Crashing.cs", "Unable to parse file");
    }

    @Test
    void reportsFailingChecks() {
        SensorContextTester context = SensorContextTester.create(projectDir);
        add(context, file("Good.cs", GOOD));

        execute(
                context,
                (scanContext, tree) -> {
                    throw new IllegalStateException("broken rule");
                });

        assertSingleError(context, "Good.cs", "broken rule");
    }

    private static void execute(SensorContextTester context, CSharpCheck check) {
        CryptoCSharpSensor.execute(context, List.of(check), null);
    }

    private static void assertSingleError(
            SensorContextTester context, String fileName, String message) {
        assertThat(context.allAnalysisErrors())
                .singleElement()
                .satisfies(error -> {
                    assertThat(error.inputFile().filename()).isEqualTo(fileName);
                    assertThat(error.message()).contains(message);
                });
    }

    private static void add(SensorContextTester context, InputFile file) {
        context.fileSystem().add(file);
    }

    private InputFile file(String name, String content) {
        return new TestInputFileBuilder("", name)
                .setModuleBaseDir(projectDir)
                .setProjectBaseDir(projectDir)
                .setContents(content)
                .setCharset(StandardCharsets.UTF_8)
                .setLanguage("cs")
                .setType(InputFile.Type.MAIN)
                .build();
    }
}
