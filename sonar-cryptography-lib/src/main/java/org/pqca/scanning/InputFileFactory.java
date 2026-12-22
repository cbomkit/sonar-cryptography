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

import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import jakarta.annotation.Nonnull;
import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.MalformedInputException;
import java.nio.file.Files;
import org.sonar.api.batch.fs.InputFile;

final class InputFileFactory {
    /** U+FEFF, written as a code point because the style rules forbid unicode escapes. */
    private static final char BYTE_ORDER_MARK = 0xFEFF;

    private InputFileFactory() {}

    @Nonnull
    static InputFile create(@Nonnull File root, @Nonnull File file, @Nonnull String language)
            throws IOException {
        // Try UTF-8 first and allow ISO-8859-1 for older source files.
        Charset encoding = UTF_8;
        String contents;
        try {
            contents = Files.readString(file.toPath(), encoding);
        } catch (MalformedInputException malformed) {
            encoding = ISO_8859_1;
            contents = Files.readString(file.toPath(), encoding);
        }

        // Drop a UTF-8 byte order mark like SonarQube's own file reading, so offsets match.
        if (encoding == UTF_8 && !contents.isEmpty() && contents.charAt(0) == BYTE_ORDER_MARK) {
            contents = contents.substring(1);
        }

        // Key inputs relative to the checkout so two modules' src/Hash.java stay distinct.
        return new TestInputFileBuilder("", root, file)
                .setProjectBaseDir(root.toPath())
                .setContents(contents)
                .setCharset(encoding)
                .setType(InputFile.Type.MAIN)
                .setLanguage(language)
                .build();
    }
}
