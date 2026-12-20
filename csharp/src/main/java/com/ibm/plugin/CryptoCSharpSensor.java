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

import com.ibm.engine.language.csharp.CSharpCheck;
import com.ibm.engine.language.csharp.CSharpScanContext;
import com.ibm.engine.language.csharp.CSharpTreeConverter;
import com.ibm.engine.language.csharp.antlr.CSharpLexer;
import com.ibm.engine.language.csharp.antlr.CSharpParser;
import com.ibm.engine.language.csharp.tree.CSharpBlockTree;
import java.io.IOException;
import java.nio.file.Path;
import java.util.Collection;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.antlr.v4.runtime.CharStreams;
import org.antlr.v4.runtime.CommonTokenStream;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.batch.fs.FileSystem;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.batch.rule.CheckFactory;
import org.sonar.api.batch.sensor.Sensor;
import org.sonar.api.batch.sensor.SensorContext;
import org.sonar.api.batch.sensor.SensorDescriptor;

/**
 * Custom sensor for executing cryptography detection rules on C# source files.
 *
 * <p>Unlike Java/Python (which use SonarQube's {@code CheckRegistrar}) and Go (which reuses the
 * sonar-go {@code ChecksVisitor}), C# requires a fully custom sensor because sonar-csharp exposes
 * no public custom rule API. Each .cs file is parsed independently with the ANTLR4-based
 * CSharpLexer/CSharpParser, and detection checks are invoked directly for every method body found.
 */
public class CryptoCSharpSensor implements Sensor {
    private static final Logger LOG = LoggerFactory.getLogger(CryptoCSharpSensor.class);

    private final Collection<CSharpCheck> checks;

    public CryptoCSharpSensor(@Nonnull CheckFactory checkFactory) {
        this.checks =
                checkFactory
                        .<CSharpCheck>create(CSharpScannerRuleDefinition.REPOSITORY_KEY)
                        .addAnnotatedChecks(CSharpRuleList.getChecks())
                        .all();
    }

    @Override
    public void describe(@Nonnull SensorDescriptor descriptor) {
        descriptor.onlyOnLanguage("cs").name("Cryptography for C#");
    }

    @Override
    public void execute(@Nonnull SensorContext context) {
        // The sensor's base directory can be a module directory. Defer to the project-level
        // post-job so the module prefix is preserved.
        execute(context, checks, null);
    }

    public static void execute(
            @Nonnull SensorContext context,
            @Nonnull Collection<CSharpCheck> checks,
            @Nullable Path projectDirectory) {
        if (checks.isEmpty()) {
            return;
        }

        FileSystem fs = context.fileSystem();
        Iterable<InputFile> csFiles =
                fs.inputFiles(
                        fs.predicates()
                                .and(
                                        fs.predicates().hasLanguage("cs"),
                                        fs.predicates().hasType(InputFile.Type.MAIN)));

        for (InputFile inputFile : csFiles) {
            if (context.isCancelled()) {
                return;
            }
            analyzeFile(context, checks, inputFile, projectDirectory);
        }
    }

    private static void analyzeFile(
            @Nonnull SensorContext context,
            @Nonnull Collection<CSharpCheck> checks,
            @Nonnull InputFile inputFile,
            @Nullable Path projectDirectory) {
        String content;
        try {
            content = inputFile.contents();
        } catch (IOException e) {
            LOG.warn("Unable to read file: {}", inputFile, e);
            reportAnalysisError(context, inputFile, "Unable to read file: " + e.getMessage());
            return;
        }

        CSharpParser.Compilation_unitContext parseTree = parseContent(content, inputFile, context);
        if (parseTree == null) {
            reportAnalysisError(context, inputFile, "Unable to parse file");
            return;
        }

        CSharpTreeConverter converter = new CSharpTreeConverter();
        List<CSharpBlockTree> methodBodies = converter.extractMethodBodies(parseTree);
        if (methodBodies.isEmpty()) {
            return;
        }

        CSharpScanContext scanContext =
                new CSharpScanContext(
                        context,
                        inputFile,
                        CSharpScannerRuleDefinition.REPOSITORY_KEY,
                        projectDirectory);

        for (CSharpBlockTree blockTree : methodBodies) {
            for (CSharpCheck check : checks) {
                try {
                    check.scan(scanContext, blockTree);
                } catch (RuntimeException e) {
                    LOG.warn(
                            "Error running check {} on {}: {}",
                            check.getClass().getSimpleName(),
                            inputFile,
                            e.getMessage(),
                            e);
                    reportAnalysisError(
                            context,
                            inputFile,
                            "Error running check "
                                    + check.getClass().getSimpleName()
                                    + ": "
                                    + e.getMessage());
                }
            }
        }
    }

    private static void reportAnalysisError(
            @Nonnull SensorContext context, @Nonnull InputFile inputFile, @Nonnull String message) {
        context.newAnalysisError().onFile(inputFile).message(message).save();
    }

    /**
     * Parses the file, handling conditional compilation in two attempts.
     *
     * <p>Conditional regions are skipped by the grammar, which costs whole files' worth of
     * cryptography, so they are neutralized first with every branch active. That is not always
     * valid C#: a conditional may split a single construct instead of enclosing whole ones, and the
     * resulting parse failure costs the rest of the file. When the broad attempt reports errors,
     * the file is parsed again with one branch per chain, which is valid by construction, and
     * whichever attempt parsed cleaner is kept. See {@code CSharpConditionalDirectives}.
     */
    @Nullable private static CSharpParser.Compilation_unitContext parseContent(
            @Nonnull String content, @Nonnull InputFile inputFile, @Nonnull SensorContext context) {
        try {
            ParseAttempt allBranches =
                    parseAttempt(CSharpConditionalDirectives.neutralize(content), inputFile);
            if (allBranches.listener().errorCount() == 0) {
                return allBranches.tree();
            }

            ParseAttempt firstBranch =
                    parseAttempt(CSharpConditionalDirectives.selectFirstBranch(content), inputFile);
            ParseAttempt kept =
                    firstBranch.listener().errorCount() < allBranches.listener().errorCount()
                            ? firstBranch
                            : allBranches;
            kept.listener().flushToLog();
            if (kept.listener().errorCount() > 0) {
                reportAnalysisError(
                        context,
                        inputFile,
                        "Parsed with "
                                + kept.listener().errorCount()
                                + " syntax error(s) so the code was not analyzed");
            }
            return kept.tree();
        } catch (RuntimeException e) {
            LOG.warn("Unable to parse file: {}", inputFile, e);
            return null;
        }
    }

    private record ParseAttempt(
            @Nullable CSharpParser.Compilation_unitContext tree,
            @Nonnull CSharpParserErrorListener listener) {}

    @Nonnull
    private static ParseAttempt parseAttempt(@Nonnull String source, @Nonnull InputFile inputFile) {
        CSharpParserErrorListener listener = new CSharpParserErrorListener(inputFile);

        CSharpLexer lexer = new CSharpLexer(CharStreams.fromString(source, inputFile.toString()));
        lexer.removeErrorListeners();
        lexer.addErrorListener(listener);

        CommonTokenStream tokens = new CommonTokenStream(lexer);
        CSharpParser parser = new CSharpParser(tokens);
        parser.removeErrorListeners();
        parser.addErrorListener(listener);

        return new ParseAttempt(parser.compilation_unit(), listener);
    }
}
