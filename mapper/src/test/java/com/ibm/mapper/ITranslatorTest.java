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
package com.ibm.mapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.groups.Tuple.tuple;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.language.IScanContext;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.Unknown;
import com.ibm.mapper.model.algorithms.MGF1;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.model.algorithms.SHA2;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.api.Test;

class ITranslatorTest {
    private static final DetectionLocation LOCATION = new DetectionLocation("Test.java");

    @LibraryVersions(library = "translator-test-lib", since = "2.0", note = "test")
    static final class LibrarySet extends DetectionRuleSet<String> {
        @Nonnull
        @Override
        protected List<IDetectionRule<String>> buildRules() {
            return List.of(rule("test.Library"));
        }
    }

    @LibraryVersions(library = "translator-test-platform", platform = true, note = "test")
    static final class PlatformSet extends DetectionRuleSet<String> {
        @Nonnull
        @Override
        protected List<IDetectionRule<String>> buildRules() {
            return List.of(rule("test.Platform"));
        }
    }

    /** Records the location each value is translated with. */
    static final class RecordingTranslator extends ITranslator<Object, String, Object, Object> {
        final List<DetectionLocation> locations = new ArrayList<>();

        @Nonnull
        @Override
        protected Optional<INode> translate(
                @Nonnull IValue<String> value,
                @Nonnull DetectionContext detectionValueContext,
                @Nonnull String filePath) {
            final DetectionLocation location = locationOf(value.getLocation(), filePath);
            locations.add(location);
            return Optional.of(new Unknown(location));
        }

        @Nullable @Override
        protected DetectionLocation getDetectionContextFrom(
                @Nonnull String location, @Nullable String library, @Nonnull String filePath) {
            return new DetectionLocation(filePath, 1, 0, List.of(location), library);
        }
    }

    @Test
    void locatesEachFindingWithTheLibraryOfItsOwnRuleSet() {
        // a platform finding whose dependent rule is a library's, then the platform's again
        final DetectionStore<Object, String, Object, Object> child =
                store(RuleSets.rulesOf(LibrarySet.class).get(0), "child", List.of());
        final DetectionStore<Object, String, Object, Object> root =
                store(RuleSets.rulesOf(PlatformSet.class).get(0), "root", List.of(child));
        final DetectionStore<Object, String, Object, Object> sibling =
                store(RuleSets.rulesOf(PlatformSet.class).get(0), "sibling", List.of());

        final RecordingTranslator translator = new RecordingTranslator();
        translator.translate(root);
        translator.translate(sibling);

        assertThat(translator.locations)
                .extracting(
                        location -> location.keywords().get(0),
                        location -> location.libraryIfAny().orElse(null),
                        location ->
                                location.libraryRangeIfAny()
                                        .map(LibraryRange::notation)
                                        .orElse(null))
                .containsExactly(
                        tuple("root", "translator-test-platform", null),
                        tuple("child", "translator-test-lib", "translator-test-lib@[2.0,)"),
                        tuple("sibling", "translator-test-platform", null));
    }

    @Test
    void keepsAlternativeOaepDigestsInSeparateTrees() {
        // Two detected argument values describe two possible uses of the same RSA call.
        final List<INode> nodes =
                translateOaep(new OAEP(LOCATION), new SHA2(256, LOCATION), new SHA2(384, LOCATION));

        // The translator must still find the first digest after RSA puts it under OAEP.
        assertThat(nodes)
                .extracting(INode::asString)
                .containsExactlyInAnyOrder("RSA-OAEP-SHA-256", "RSA-OAEP-SHA-384");
        assertThat(nodes)
                .allSatisfy(node -> {
                    assertThat(node.hasChildOfType(MessageDigest.class)).isEmpty();
                    assertThat(node.hasChildOfType(Padding.class).orElseThrow().getChildren())
                            .containsOnlyKeys(MessageDigest.class);
                });
    }

    @Test
    void distinguishesMaskAlternativesWithTheSameName() {
        // Only the digest under the mask varies across candidates.
        final List<INode> nodes =
                translateOaep(
                        new OAEP(new SHA2(256, LOCATION), LOCATION),
                        new MGF1(new SHA2(256, LOCATION)),
                        new MGF1(new SHA2(384, LOCATION)));

        // The common name must not hide either variant.
        assertThat(nodes)
                .extracting(INode::asString)
                .containsExactly("RSA-OAEP-SHA-256-MGF1", "RSA-OAEP-SHA-256-MGF1");
        assertThat(nodes)
                .extracting(node ->
                        ((OAEP) node.getChildren().get(Padding.class))
                                .getMGF()
                                .orElseThrow()
                                .hasChildOfType(MessageDigest.class)
                                .orElseThrow()
                                .asString())
                .containsExactlyInAnyOrder("SHA-256", "SHA-384");
    }

    @Test
    void distinguishesMaskAlternativesAttachedDirectlyToPadding() {
        // A translator can also receive the padding itself as the parent of both masks.
        final List<INode> nodes =
                translateCandidates(
                        new OAEP(LOCATION),
                        new MGF1(new SHA2(256, LOCATION)),
                        new MGF1(new SHA2(384, LOCATION)));

        // Both candidates are named MGF1, but their child digests differ.
        assertThat(nodes)
                .extracting(node ->
                        ((OAEP) node)
                                .getMGF()
                                .orElseThrow()
                                .hasChildOfType(MessageDigest.class)
                                .orElseThrow()
                                .asString())
                .containsExactlyInAnyOrder("SHA-256", "SHA-384");
    }

    @Test
    void keepsADetectionThatMatchesTheDefaultWhenAnotherValueFollows() {
        // The first detection confirms the default before a second alternative arrives.
        final OAEP padding = new OAEP(new SHA2(256, LOCATION, NodeOrigin.DEFAULT), LOCATION);
        final List<INode> nodes =
                translateOaep(padding, new SHA2(256, LOCATION), new SHA2(384, LOCATION));

        // Both argument values were observed in the source.
        assertThat(nodes)
                .extracting(INode::asString)
                .containsExactlyInAnyOrder("RSA-OAEP-SHA-256", "RSA-OAEP-SHA-384");
    }

    @Test
    void replacesOnlyTheDefaultOfTheCurrentOaepOccurrence() {
        // The second candidate is inferred, so the detected value takes precedence.
        final OAEP shared = new OAEP(new SHA2(256, LOCATION, NodeOrigin.DEFAULT), LOCATION);
        final List<INode> nodes =
                translateOaep(
                        shared,
                        new SHA2(384, LOCATION),
                        new SHA2(512, LOCATION, NodeOrigin.ENRICHED));

        // A caller can use the original padding for another occurrence.
        assertThat(nodes).extracting(INode::asString).containsExactly("RSA-OAEP-SHA-384");
        assertThat(shared.getDigest().map(INode::asString)).contains("SHA-256");
    }

    @Nonnull
    private static List<INode> translateOaep(
            @Nonnull OAEP padding, @Nonnull INode first, @Nonnull INode second) {
        final RSA rsa = new RSA(LOCATION);
        rsa.put(padding);
        return translateCandidates(rsa, first, second);
    }

    @Nonnull
    private static List<INode> translateCandidates(
            @Nonnull INode parent, @Nonnull INode first, @Nonnull INode second) {
        // Give the traverser two candidates for the same parameter.
        final var rule = rule("test.Parent");
        final var left = store(rule, "first", List.of());
        final var right = store(rule, "second", List.of());
        final var root = store(rule, "root", List.of(left, right));

        // Each candidate belongs to the same parent.
        final var traverser =
                new ITranslator.Traverser<>(
                        root,
                        store -> {
                            if (store == root) {
                                return Map.of(-1, List.of(parent));
                            }
                            return Map.of(-1, List.of(store == left ? first : second));
                        });
        return traverser.translate();
    }

    @Test
    void locatesAFindingOfARuleBuiltOutsideTheRegistryWithoutALibrary() {
        final DetectionStore<Object, String, Object, Object> loose =
                store(rule("test.Loose"), "loose", List.of());
        final RecordingTranslator translator = new RecordingTranslator();
        translator.translate(loose);
        assertThat(translator.locations)
                .singleElement()
                .satisfies(location -> {
                    assertThat(location.libraryIfAny()).isEmpty();
                    assertThat(location.libraryRangeIfAny()).isEmpty();
                });
    }

    @Nonnull
    private static IDetectionRule<String> rule(@Nonnull String owner) {
        return new DetectionRuleBuilder<String>()
                .createDetectionRule()
                .forObjectTypes(owner)
                .forMethods("call")
                .shouldBeDetectedAs(new ValueActionFactory<>(owner))
                .withoutParameters()
                .buildForContext(new DigestContext())
                .withoutDependingDetectionRules();
    }

    @Nonnull
    @SuppressWarnings("unchecked")
    private static DetectionStore<Object, String, Object, Object> store(
            @Nonnull IDetectionRule<String> rule,
            @Nonnull String value,
            @Nonnull List<DetectionStore<Object, String, Object, Object>> children) {
        final DetectionStore<Object, String, Object, Object> store = mock(DetectionStore.class);
        final IScanContext<Object, String> scanContext = mock(IScanContext.class);
        when(scanContext.getRelativePath()).thenReturn("Test.java");
        when(store.getScanContext()).thenReturn(scanContext);
        when(store.getDetectionRule()).thenReturn(rule);
        when(store.getDetectionValueContext()).thenReturn(rule.detectionValueContext());
        when(store.getActionValue()).thenReturn(Optional.of(new ValueAction<>(value, value)));
        // a mock's detectionValuesForEachParameter and childrenForEachParameter visit nothing
        when(store.getChildrenForMethod()).thenReturn(children);
        return store;
    }
}
