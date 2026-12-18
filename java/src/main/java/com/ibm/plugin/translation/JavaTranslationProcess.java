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
package com.ibm.plugin.translation;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Finding;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.rule.RuleSets;
import com.ibm.enricher.Enricher;
import com.ibm.mapper.ITranslationProcess;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.Reorganizer;
import com.ibm.mapper.utils.Utils;
import com.ibm.plugin.translation.translator.JavaTranslator;
import java.util.List;
import java.util.function.Consumer;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

public final class JavaTranslationProcess
        extends ITranslationProcess<JavaCheck, Tree, Symbol, JavaFileScannerContext> {

    private static final Enricher ENRICHER = new Enricher();
    private final NimbusSignatures nimbusSignatures = new NimbusSignatures();

    public JavaTranslationProcess(@Nonnull List<IReorganizerRule> reorganizerRules) {
        super(reorganizerRules);
    }

    /** Returns true for evidence that needs to be combined with other findings in this file. */
    public boolean collect(
            @Nonnull Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext> finding) {
        return finding.detectionStore().getDetectionValueContext() instanceof SignatureContext
                && nimbusSignatures.collect(finding);
    }

    /** Report deferred findings while their source trees and scanner context are still live. */
    public void finishFile(
            @Nonnull Consumer<Finding<JavaCheck, Tree, Symbol, JavaFileScannerContext>> report) {
        nimbusSignatures.finish(report);
    }

    @Override
    @Nonnull
    public List<INode> initiate(
            @Nonnull
                    DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext>
                            rootDetectionStore) {
        // 1. Translate
        final JavaTranslator javaTranslator = new JavaTranslator();
        final List<INode> translatedValues = javaTranslator.translate(rootDetectionStore);
        nimbusSignatures.applyHeader(rootDetectionStore, translatedValues);
        Utils.printNodeTree("translated ", translatedValues);

        // 2. Reorganize
        final Reorganizer javaReorganizer = new Reorganizer(reorganizerRules);
        final List<INode> reorganizedValues = javaReorganizer.reorganize(translatedValues);
        Utils.printNodeTree("reorganised", reorganizedValues);

        // 3. Enrich
        final List<INode> enrichedValues =
                ENRICHER.enrich(
                        RuleSets.libraryOf(rootDetectionStore.getDetectionRule()),
                        reorganizedValues);
        Utils.printNodeTree("enriched   ", enrichedValues);

        return enrichedValues.stream().toList();
    }
}
