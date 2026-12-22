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

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sonar.api.batch.fs.InputFile;

class InputFileFactoryTest {
    private static final byte[] UTF_8_BOM = {(byte) 0xEF, (byte) 0xBB, (byte) 0xBF};

    @Test
    void keysInputsRelativeToTheCheckoutAsMainSources(@TempDir Path root) throws Exception {
        // The same file name in two modules must produce two distinct keys.
        Path first = Files.createDirectories(root.resolve("first/src"));
        Path second = Files.createDirectories(root.resolve("second/src"));
        Path a = Files.writeString(first.resolve("Hash.java"), "class Hash {}\n");
        Path b = Files.writeString(second.resolve("Hash.java"), "class Hash {}\n");

        InputFile one = InputFileFactory.create(root.toFile(), a.toFile(), "java");
        InputFile two = InputFileFactory.create(root.toFile(), b.toFile(), "java");
        assertThat(one.relativePath()).isEqualTo("first/src/Hash.java");
        assertThat(two.relativePath()).isEqualTo("second/src/Hash.java");
        assertThat(one.type()).isEqualTo(InputFile.Type.MAIN);
        assertThat(one.language()).isEqualTo("java");
        assertThat(one.charset()).isEqualTo(UTF_8);
    }

    @Test
    void fallsBackToIso88591ForInvalidUtf8(@TempDir Path root) throws Exception {
        // "café" in ISO-8859-1 is not valid UTF-8.
        Path file = Files.writeString(root.resolve("hash.c"), "// café\n", ISO_8859_1);
        InputFile input = InputFileFactory.create(root.toFile(), file.toFile(), "cxx");
        assertThat(input.charset()).isEqualTo(ISO_8859_1);
        assertThat(input.contents()).isEqualTo("// café\n");
        assertThat(input.language()).isEqualTo("cxx");
    }

    @Test
    void dropsAUtf8ByteOrderMarkLikeSonarQube(@TempDir Path root) throws Exception {
        // Editors such as Visual Studio write a mark before the first character.
        Path file = root.resolve("Hash.cs");
        Files.write(file, UTF_8_BOM);
        Files.writeString(file, "#if DEBUG\n", StandardOpenOption.APPEND);

        InputFile input = InputFileFactory.create(root.toFile(), file.toFile(), "cs");
        assertThat(input.contents()).isEqualTo("#if DEBUG\n");
        assertThat(input.charset()).isEqualTo(UTF_8);
        assertThat(input.lines()).isEqualTo(2);
    }
}
