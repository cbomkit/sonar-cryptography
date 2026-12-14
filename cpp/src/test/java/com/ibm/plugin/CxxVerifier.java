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

import com.sonar.cxx.sslr.api.AstNode;
import com.sonar.cxx.sslr.api.Grammar;
import com.sonar.cxx.sslr.api.Token;
import com.sonar.cxx.sslr.api.Trivia;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Locale;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.cxx.CxxAstScanner;
import org.sonar.cxx.squidbridge.SquidAstVisitor;
import org.sonar.cxx.squidbridge.api.CheckMessage;
import org.sonar.cxx.squidbridge.api.SourceFile;
import org.sonarsource.analyzer.commons.checks.verifier.SingleFileVerifier;

/**
 * Scans a C/C++ fixture with a check, as the sonar-cxx sensor does, and compares the issues the
 * check reports with the fixture's {@code // Noncompliant {{message}}} comments.
 *
 * <p>The fixture's {@code #include} directives are not resolved, so names defined in headers, such
 * as OpenSSL's macros, have no definition.
 */
public final class CxxVerifier {

    private static final Path BASE_DIR = Paths.get("src", "test", "files");

    private CxxVerifier() {
        // utility class
    }

    /** Verifies that the check reports exactly the issues the fixture's comments expect. */
    public static void verify(@Nonnull String fileName, @Nonnull SquidAstVisitor<Grammar> check) {
        scan(fileName, check).assertOneOrMoreIssues();
    }

    /** Verifies that the check reports no issue in the fixture. */
    public static void verifyNoIssue(
            @Nonnull String fileName, @Nonnull SquidAstVisitor<Grammar> check) {
        scan(fileName, check).assertNoIssues();
    }

    @Nonnull
    private static SingleFileVerifier scan(
            @Nonnull String fileName, @Nonnull SquidAstVisitor<Grammar> check) {
        final Path path = BASE_DIR.resolve(fileName);
        final String content = read(path);
        final InputFile inputFile =
                TestInputFileBuilder.create("", path.toString())
                        .setCharset(StandardCharsets.UTF_8)
                        .setContents(content)
                        .build();

        final SingleFileVerifier verifier = SingleFileVerifier.create(path, StandardCharsets.UTF_8);
        final CommentCollector comments = new CommentCollector(verifier);
        final SourceFile sourceFile = CxxAstScanner.scanSingleInputFile(inputFile, comments, check);
        for (CheckMessage message : sourceFile.getCheckMessages()) {
            verifier.reportIssue(message.getText(Locale.ENGLISH)).onLine(message.getLine());
        }
        return verifier;
    }

    @Nonnull
    private static String read(@Nonnull Path path) {
        try {
            return Files.readString(path, StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read " + path, e);
        }
    }

    /** Passes the comments of the parsed file to the verifier. */
    private static final class CommentCollector extends SquidAstVisitor<Grammar> {

        @Nonnull private final SingleFileVerifier verifier;

        private CommentCollector(@Nonnull SingleFileVerifier verifier) {
            this.verifier = verifier;
        }

        @Override
        public void visitFile(@Nullable AstNode astNode) {
            if (astNode != null) {
                astNode.getTokens().forEach(this::addComments);
            }
        }

        private void addComments(@Nonnull Token token) {
            for (Trivia trivia : token.getTrivia()) {
                if (trivia.isComment()) {
                    final Token comment = trivia.getToken();
                    verifier.addComment(
                            comment.getLine(), comment.getColumn() + 1, comment.getValue(), 2, 0);
                }
            }
        }
    }
}
