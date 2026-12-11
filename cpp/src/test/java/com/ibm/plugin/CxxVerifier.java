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

import com.sonar.cxx.sslr.api.Grammar;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import java.io.File;
import java.io.IOException;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import javax.annotation.Nonnull;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.cxx.CxxAstScanner;
import org.sonar.cxx.config.CxxSquidConfiguration;
import org.sonar.cxx.squidbridge.AstScanner;
import org.sonar.cxx.squidbridge.SquidAstVisitor;
import org.sonar.cxx.squidbridge.api.CheckMessage;
import org.sonar.cxx.squidbridge.api.SourceFile;
import org.sonarsource.analyzer.commons.checks.verifier.SingleFileVerifier;

/**
 * Test verifier for C++ detection rules.
 *
 * <p>Scans a C++ test file using {@link CxxAstScanner} and invokes the provided check (typically a
 * {@link TestBase} instance) which intercepts detection findings and calls {@code asserts()}.
 *
 * <p>{@link #verify} also checks the issues reported on the file against its {@code // Noncompliant
 * {{message}}} comments, as {@code GoVerifier} does for Go. The scans of several files or with
 * several checks ({@link #verifyFiles}, {@link #verifyWithChecks}) only run the checks, as the
 * issues then depend on the combination scanned.
 *
 * <p>No include directories are configured. Detection matches the literal OpenSSL API calls, so it
 * does not depend on the preprocessor expanding headers. The preprocessor may log "cannot find
 * include file" at DEBUG for the fixtures' {@code #include} lines; that is harmless.
 */
public final class CxxVerifier {

    private static final String TEST_FILES_BASE = "src/test/files/";

    private CxxVerifier() {
        // utility class
    }

    /**
     * Verifies a C++ test file by scanning it with the given check and checking the reported issues
     * against the file's {@code // Noncompliant {{message}}} comments (see {@link #assertIssues}).
     *
     * @param relativePath Path to the test file relative to {@code src/test/files/}
     * @param check The check (detection rule) to apply
     */
    public static void verify(
            @Nonnull String relativePath, @Nonnull SquidAstVisitor<Grammar> check) {
        verify(relativePath, check, StandardCharsets.UTF_8);
    }

    /**
     * Verifies a C++ test file by scanning it with the given check and specified charset.
     *
     * @param relativePath Path to the test file relative to {@code src/test/files/}
     * @param check The check (detection rule) to apply
     * @param charset The character set of the test file
     */
    @SuppressWarnings("unchecked") // CxxAstScanner.scanSingleInputFileConfig takes
    // SquidAstVisitor<Grammar>... varargs — passing a single typed visitor
    // triggers a harmless generic-array creation warning
    public static void verify(
            @Nonnull String relativePath,
            @Nonnull SquidAstVisitor<Grammar> check,
            @Nonnull Charset charset) {
        String fullPath = TEST_FILES_BASE + relativePath;
        File file = new File(fullPath);
        if (!file.isFile()) {
            throw new IllegalArgumentException("Test file not found: " + file.getAbsolutePath());
        }

        try {
            String content = new String(java.nio.file.Files.readAllBytes(file.toPath()), charset);
            InputFile inputFile =
                    TestInputFileBuilder.create("", fullPath)
                            .setCharset(charset)
                            .setProjectBaseDir(Path.of("."))
                            .setContents(content)
                            .build();

            // No include directories are configured: detection matches the literal OpenSSL API
            // calls, so it does not depend on the preprocessor expanding headers. The preprocessor
            // may log "cannot find include file" at DEBUG for the fixtures' #include lines; that is
            // harmless and does not affect detection.
            CxxSquidConfiguration squidConfig = new CxxSquidConfiguration();
            SourceFile sourceFile =
                    CxxAstScanner.scanSingleInputFileConfig(inputFile, squidConfig, check);
            assertIssues(file.toPath(), charset, content, sourceFile);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read test file: " + fullPath, e);
        }
    }

    /**
     * Verifies a C++ test file with several checks registered in the same scan, as SonarQube runs
     * all active rules of a quality profile together. Checks are registered in the given order.
     *
     * @param relativePath Path to the test file relative to {@code src/test/files/}
     * @param checks The checks (detection rules) to apply, in registration order
     */
    public static void verifyWithChecks(
            @Nonnull String relativePath, @Nonnull List<SquidAstVisitor<Grammar>> checks) {
        String fullPath = TEST_FILES_BASE + relativePath;
        File file = new File(fullPath);
        if (!file.isFile()) {
            throw new IllegalArgumentException("Test file not found: " + file.getAbsolutePath());
        }
        try {
            String content =
                    new String(
                            java.nio.file.Files.readAllBytes(file.toPath()),
                            StandardCharsets.UTF_8);
            InputFile inputFile =
                    TestInputFileBuilder.create("", fullPath)
                            .setCharset(StandardCharsets.UTF_8)
                            .setProjectBaseDir(Path.of("."))
                            .setContents(content)
                            .build();
            scan(List.of(inputFile), checks);
        } catch (IOException e) {
            throw new IllegalStateException("Failed to read test file: " + fullPath, e);
        }
    }

    /**
     * Verifies multiple C++ test files in a single scan, sharing one {@link AstScanner} (and thus
     * one {@code SquidAstVisitorContext}) across all of them — the same shape as a real multi-file
     * SonarQube analysis. Files are scanned in the given order; {@code leaveFile} fires once per
     * file as each finishes, before the next one starts, matching production behavior. Unlike
     * {@link #verify}, this does not assert a single {@code SourceFile} was produced.
     *
     * @param relativePaths Paths to the test files relative to {@code src/test/files/}, in scan
     *     order
     * @param check The check (detection rule) to apply across all files
     */
    public static void verifyFiles(
            @Nonnull List<String> relativePaths, @Nonnull SquidAstVisitor<Grammar> check) {
        verifyFiles(relativePaths, check, StandardCharsets.UTF_8);
    }

    /**
     * Verifies multiple C++ test files in a single scan, sharing one {@link AstScanner} (and thus
     * one {@code SquidAstVisitorContext}) across all of them — the same shape as a real multi-file
     * SonarQube analysis. Files are scanned in the given order; {@code leaveFile} fires once per
     * file as each finishes, before the next one starts, matching production behavior. Unlike
     * {@link #verify}, this does not assert a single {@code SourceFile} was produced.
     *
     * @param relativePaths Paths to the test files relative to {@code src/test/files/}, in scan
     *     order
     * @param check The check (detection rule) to apply across all files
     * @param charset The character set of the test files
     */
    public static void verifyFiles(
            @Nonnull List<String> relativePaths,
            @Nonnull SquidAstVisitor<Grammar> check,
            @Nonnull Charset charset) {
        List<InputFile> inputFiles = new ArrayList<>(relativePaths.size());
        for (String relativePath : relativePaths) {
            String fullPath = TEST_FILES_BASE + relativePath;
            File file = new File(fullPath);
            if (!file.isFile()) {
                throw new IllegalArgumentException(
                        "Test file not found: " + file.getAbsolutePath());
            }
            try {
                String content =
                        new String(java.nio.file.Files.readAllBytes(file.toPath()), charset);
                inputFiles.add(
                        TestInputFileBuilder.create("", fullPath)
                                .setCharset(charset)
                                .setProjectBaseDir(Path.of("."))
                                .setContents(content)
                                .build());
            } catch (IOException e) {
                throw new IllegalStateException("Failed to read test file: " + fullPath, e);
            }
        }
        scan(inputFiles, check);
    }

    /**
     * Verifies test files given as absolute filesystem paths, e.g. files generated into a JUnit
     * {@code @TempDir} rather than checked in under {@code src/test/files/}. Otherwise identical to
     * {@link #verifyFiles(List, SquidAstVisitor)}: one shared {@link AstScanner} across all files,
     * scanned in order, {@code leaveFile} firing per file as production does.
     *
     * @param absolutePaths Absolute paths to the test files, in scan order
     * @param check The check (detection rule) to apply across all files
     */
    public static void verifyAbsoluteFiles(
            @Nonnull List<Path> absolutePaths, @Nonnull SquidAstVisitor<Grammar> check) {
        List<InputFile> inputFiles = new ArrayList<>(absolutePaths.size());
        for (Path path : absolutePaths) {
            try {
                String content =
                        new String(java.nio.file.Files.readAllBytes(path), StandardCharsets.UTF_8);
                inputFiles.add(
                        TestInputFileBuilder.create("", path.toAbsolutePath().toString())
                                .setCharset(StandardCharsets.UTF_8)
                                .setProjectBaseDir(path.getParent())
                                .setContents(content)
                                .build());
            } catch (IOException e) {
                throw new IllegalStateException("Failed to read test file: " + path, e);
            }
        }
        scan(inputFiles, check);
    }

    // No include directories are configured: detection matches the literal OpenSSL API calls, so
    // it does not depend on the preprocessor expanding headers.
    private static void scan(
            @Nonnull List<InputFile> inputFiles, @Nonnull SquidAstVisitor<Grammar> check) {
        scan(inputFiles, List.of(check));
    }

    @SuppressWarnings("unchecked") // generic varargs of CxxAstScanner.create
    private static void scan(
            @Nonnull List<InputFile> inputFiles, @Nonnull List<SquidAstVisitor<Grammar>> checks) {
        CxxSquidConfiguration squidConfig = new CxxSquidConfiguration();
        AstScanner<Grammar> scanner =
                CxxAstScanner.create(squidConfig, checks.toArray(new SquidAstVisitor[0]));
        scanner.scanInputFiles(inputFiles);
    }

    /**
     * Checks the issues reported on a file against its {@code // Noncompliant} comments, as {@code
     * GoVerifier} does: each reported issue needs a comment on its line, or one pointing to it with
     * {@code @+n} / {@code @-n}, giving its message in {@code {{...}}}, and each such comment needs
     * a reported issue.
     */
    private static void assertIssues(
            @Nonnull Path path,
            @Nonnull Charset charset,
            @Nonnull String content,
            @Nonnull SourceFile sourceFile) {
        SingleFileVerifier verifier = SingleFileVerifier.create(path, charset);
        for (LineComment comment : lineComments(content)) {
            verifier.addComment(comment.line(), comment.column(), comment.text(), 2, 0);
        }
        for (CheckMessage message : sourceFile.getCheckMessages()) {
            verifier.reportIssue(message.getText(Locale.ENGLISH)).onLine(message.getLine());
        }
        verifier.assertOneOrMoreIssues();
    }

    /** A {@code //} comment: its 1-based line and column, and its text including {@code //}. */
    record LineComment(int line, int column, @Nonnull String text) {}

    /** The {@code //} comments of C/C++ source, outside string and character literals. */
    @Nonnull
    static List<LineComment> lineComments(@Nonnull String content) {
        List<LineComment> comments = new ArrayList<>();
        String[] lines = content.split("\\R", -1);
        boolean inBlockComment = false;
        for (int lineIndex = 0; lineIndex < lines.length; lineIndex++) {
            String line = lines[lineIndex];
            char quote = 0;
            for (int i = 0; i < line.length(); i++) {
                char c = line.charAt(i);
                char next = i + 1 < line.length() ? line.charAt(i + 1) : 0;
                if (inBlockComment) {
                    if (c == '*' && next == '/') {
                        inBlockComment = false;
                        i++;
                    }
                } else if (quote != 0) {
                    if (c == '\\') {
                        i++;
                    } else if (c == quote) {
                        quote = 0;
                    }
                } else if (c == '"' || c == '\'') {
                    quote = c;
                } else if (c == '/' && next == '*') {
                    inBlockComment = true;
                    i++;
                } else if (c == '/' && next == '/') {
                    comments.add(new LineComment(lineIndex + 1, i + 1, line.substring(i)));
                    break;
                }
            }
        }
        return comments;
    }
}
