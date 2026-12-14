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
package com.ibm.plugin.rules.detection.version;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.AlgorithmParameter;
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import com.ibm.output.cyclondx.LibraryRangeProperties;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.rules.detection.bc.BouncyCastleJars;
import com.ibm.rules.issue.Issue;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * The fixture uses ML-DSA from both packages 1.85 ships it in, {@code pqc.crypto.mldsa} (until
 * 1.86) and {@code crypto.signers} (since 1.84), and always scans against 1.85, so the selection,
 * not the classpath, decides which rule runs.
 */
class LibrarySelectionTest extends TestBase {

    private static final String FILE =
            "src/test/files/rules/detection/version/BcLibrarySelectionTestFile.java";
    private static final String NESTED =
            "src/test/files/rules/detection/version/BcLibrarySelectionNestedTestFile.java";

    private final List<String> parameterSets = new ArrayList<>();

    private final Map<String, String> ranges = new LinkedHashMap<>();

    private final List<INode> nodes = new ArrayList<>();

    @AfterEach
    void selectEveryRuleAgain() {
        LibrarySelections.reset();
    }

    @Test
    void runsEveryRuleWithoutSelection() {
        scan(null);
        assertThat(ranges)
                .containsOnlyKeys(
                        "pqc.crypto.mldsa.MLDSASigner",
                        "crypto.signers.MLDSASigner",
                        "RSAKeyPairGenerator");
    }

    @Test
    void skipsRuleSetsForLaterReleases() {
        scan("bcprov@1.81");
        assertThat(ranges).containsOnlyKeys("pqc.crypto.mldsa.MLDSASigner", "RSAKeyPairGenerator");
    }

    @Test
    void skipsRuleSetsForEarlierReleases() {
        scan("bcprov@1.86");
        assertThat(ranges).containsOnlyKeys("crypto.signers.MLDSASigner", "RSAKeyPairGenerator");
    }

    @Test
    void runsEveryRuleSetWhoseRangeHoldsTheRelease() {
        scan("bcprov@1.85");
        assertThat(ranges)
                .containsOnlyKeys(
                        "pqc.crypto.mldsa.MLDSASigner",
                        "crypto.signers.MLDSASigner",
                        "RSAKeyPairGenerator");
    }

    @Test
    void skipsEveryBouncyCastleRuleSetWhenOnlyAnotherLibraryIsGiven() {
        // an id only this test declares stands in for another library
        LibrarySelections.set(LibrarySelection.parse("other@1.0", Set.of("bcprov", "other")));
        CheckVerifier.newVerifier()
                .onFile(FILE)
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release("1.85"))
                .verifyNoIssues();
        assertThat(ranges).isEmpty();
    }

    @Test
    void recordsTheRangeOfTheRuleSetInTheCbom() throws Exception {
        scan(null);
        assertThat(ranges)
                .containsEntry("pqc.crypto.mldsa.MLDSASigner", "bcprov@[1.79,1.86)")
                .containsEntry("crypto.signers.MLDSASigner", "bcprov@[1.84,)")
                // a rule set for every release of the library records just the library
                .containsEntry("RSAKeyPairGenerator", "bcprov@*");

        final Bom bom = new CBOMOutputFileFactory().createOutputFormat(nodes).getBom();
        // both signers are ML-DSA: one component, which lists the range of each
        assertThat(libraries(bom, "ML-DSA"))
                .containsExactly("bcprov@[1.79,1.86)", "bcprov@[1.84,)");
        assertThat(libraries(bom, "RSA")).containsExactly("bcprov@*");

        final String json = BomGeneratorFactory.createJson(Version.VERSION_16, bom).toJsonString();
        assertThat(new JsonParser().validate(json, Version.VERSION_16)).isEmpty();
    }

    @Test
    void followsOnlySelectedRuleSetsFromAFinding() {
        // the signer's rule set serves every release; the key parameters it is initialised with
        // are read by a rule set for 1.84 on, which is followed from the init call
        scan(null, NESTED);
        assertThat(ranges).containsKey("RSADigestSigner");
        assertThat(parameterSets).containsExactly("ml_dsa_65");

        // with 1.81 the signer is still found, but the 1.84+ parameter rule is not followed
        ranges.clear();
        parameterSets.clear();
        scan("bcprov@1.81", NESTED);
        assertThat(ranges).containsKey("RSADigestSigner");
        assertThat(parameterSets).isEmpty();
    }

    private void scan(@Nullable String libraries) {
        scan(libraries, FILE);
    }

    private void scan(@Nullable String libraries, @Nonnull String file) {
        LibrarySelections.set(LibrarySelection.parse(libraries));
        CheckVerifier.newVerifier()
                .onFile(file)
                .withChecks(this)
                .withClassPath(BouncyCastleJars.release("1.85"))
                .verifyNoIssues();
    }

    @Nonnull
    @Override
    public List<Issue<Tree>> report(
            @Nonnull Tree markerTree, @Nonnull List<INode> translatedNodes) {
        return List.of();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> findingNodes) {
        final String value = detectionStore.getDetectionValues().get(0).asString();
        final String key =
                value.equals("MLDSASigner")
                        ? location(findingNodes).keywords().get(0).contains("pqc.crypto")
                                ? "pqc.crypto.mldsa.MLDSASigner"
                                : "crypto.signers.MLDSASigner"
                        : value;
        ranges.put(
                key,
                location(findingNodes)
                        .libraryRangeIfAny()
                        .map(LibraryRange::notation)
                        .orElse(null));
        nodes.addAll(findingNodes);
        collectParameterSets(detectionStore);
    }

    private void collectParameterSets(
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store) {
        store.getDetectionValues().stream()
                .filter(value -> value instanceof AlgorithmParameter<?>)
                .forEach(value -> parameterSets.add(value.asString()));
        store.getChildren().forEach(this::collectParameterSets);
    }

    @Nonnull
    private static DetectionLocation location(@Nonnull List<INode> nodes) {
        if (nodes.get(0) instanceof ILocatedNode located) {
            return located.getDetectionContext();
        }
        throw new AssertionError("Unexpected finding: " + nodes);
    }

    @Nonnull
    private static List<String> libraries(@Nonnull Bom bom, @Nonnull String name) {
        final Component component =
                bom.getComponents().stream()
                        .filter(c -> c.getName().startsWith(name))
                        .findFirst()
                        .orElseThrow(() -> new AssertionError("No component " + name));
        if (component.getProperties() == null) {
            return List.of();
        }
        return component.getProperties().stream()
                .filter(p -> LibraryRangeProperties.PROPERTY_NAME.equals(p.getName()))
                .map(Property::getValue)
                .toList();
    }
}
