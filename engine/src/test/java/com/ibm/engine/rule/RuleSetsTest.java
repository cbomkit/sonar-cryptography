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
package com.ibm.engine.rule;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.engine.rule.version.VersionRange;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

class RuleSetsTest {

    /** Counts how often each set was actually built, so we can prove the cache works. */
    static final AtomicInteger LEAF_BUILDS = new AtomicInteger();

    static final class LeafRules extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            LEAF_BUILDS.incrementAndGet();
            return List.of();
        }
    }

    /** Builds by asking the registry for another set — the recursion the real rules do. */
    static final class ParentRules extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return RuleSets.rulesOf(LeafRules.class);
        }
    }

    static final class NoDefaultConstructor extends DetectionRuleSet<Object> {
        NoDefaultConstructor(int unused) {
            // deliberately has no no-arg constructor
        }

        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    @Test
    void returnsTheSameListInstanceOnEveryCall() {
        assertThat(RuleSets.rulesOf(LeafRules.class)).isSameAs(RuleSets.rulesOf(LeafRules.class));
    }

    @Test
    void buildsEachSetOnlyOnce() {
        int before = LEAF_BUILDS.get();
        RuleSets.rulesOf(LeafRules.class);
        RuleSets.rulesOf(LeafRules.class);
        RuleSets.rulesOf(LeafRules.class);
        assertThat(LEAF_BUILDS.get() - before).isLessThanOrEqualTo(1);
    }

    @Test
    void supportsASetThatBuildsByAskingForAnotherSet() {
        assertThat(RuleSets.rulesOf(ParentRules.class)).isSameAs(RuleSets.rulesOf(LeafRules.class));
    }

    @Test
    void returnsAnImmutableList() {
        assertThatThrownBy(() -> RuleSets.rulesOf(LeafRules.class).add(null))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void explainsItselfWhenTheClassHasNoNoArgConstructor() {
        assertThatThrownBy(() -> RuleSets.rulesOf(NoDefaultConstructor.class))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("no-argument constructor");
    }

    /** Declares one rule of its own. */
    static final class OwnRule extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of(
                    new DetectionRuleBuilder<Object>()
                            .createDetectionRule()
                            .forObjectTypes("test.Owned")
                            .forMethods("own")
                            .shouldBeDetectedAs(new ValueActionFactory<>("own"))
                            .withoutParameters()
                            .buildForContext(new DigestContext())
                            .withoutDependingDetectionRules());
        }
    }

    /** Returns another set's rule as its own, the way aggregating sets do. */
    static final class Aggregator extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return RuleSets.rulesOf(OwnRule.class);
        }
    }

    @Test
    void attributesARuleToTheSetThatBuiltItNotToOneThatReturnsIt() {
        final IDetectionRule<Object> rule = RuleSets.rulesOf(Aggregator.class).get(0);
        assertThat(RuleSets.declaringRuleSet(rule)).contains(OwnRule.class);
    }

    /** The rules another set depends on, e.g. the parameters a constructor rule follows. */
    static final class Dependency extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of(rule("test.Dependency", List.of()));
        }
    }

    /**
     * Keeps a helper rule in a field instead of returning it, and makes it depend on {@link
     * Dependency}, the way constructor rules attach their init rule.
     */
    static final class WithHelper extends DetectionRuleSet<Object> {
        static final IDetectionRule<Object> HELPER =
                rule("test.Helper", RuleSets.rulesOf(Dependency.class));

        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of(rule("test.WithHelper", List.of(HELPER)));
        }
    }

    @Test
    void attributesAHelperRuleToTheSetThatHoldsIt() {
        RuleSets.rulesOf(WithHelper.class);
        assertThat(RuleSets.declaringRuleSet(WithHelper.HELPER)).contains(WithHelper.class);
        // the helper's own dependency was built by its set first, and keeps that set
        assertThat(RuleSets.declaringRuleSet(RuleSets.rulesOf(Dependency.class).get(0)))
                .contains(Dependency.class);
    }

    @Nonnull
    private static IDetectionRule<Object> rule(
            @Nonnull String owner, @Nonnull List<IDetectionRule<Object>> next) {
        return new DetectionRuleBuilder<Object>()
                .createDetectionRule()
                .forObjectTypes(owner)
                .forMethods("call")
                .shouldBeDetectedAs(new ValueActionFactory<>(owner))
                .withoutParameters()
                .buildForContext(new DigestContext())
                .withDependingDetectionRules(next);
    }

    @Test
    void knowsNoSetForARuleBuiltOutsideTheRegistry() {
        final IDetectionRule<Object> rule =
                new DetectionRuleBuilder<Object>()
                        .createDetectionRule()
                        .forObjectTypes("test.Loose")
                        .forMethods("loose")
                        .shouldBeDetectedAs(new ValueActionFactory<>("loose"))
                        .withoutParameters()
                        .buildForContext(new DigestContext())
                        .withoutDependingDetectionRules();
        assertThat(RuleSets.declaringRuleSet(rule)).isEmpty();
        assertThat(RuleSets.versionsOfRule(rule).isUnrestricted()).isTrue();
    }

    @LibraryVersions(library = "test-lib", since = "2.0", note = "test")
    static final class Versioned extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of(rule("test.Versioned", List.of()));
        }
    }

    @Test
    void readsTheVersionsOfTheSetThatDeclaresARule() {
        final IDetectionRule<Object> rule = RuleSets.rulesOf(Versioned.class).get(0);
        assertThat(RuleSets.versionsOfRule(rule).library()).isEqualTo("test-lib");
        assertThat(RuleSets.versionsOfRule(rule).range()).isEqualTo(VersionRange.of("2.0", ""));
        assertThat(RuleSets.versionsOfRule(RuleSets.rulesOf(OwnRule.class).get(0)).isUnrestricted())
                .isTrue();
    }

    @LibraryVersions(library = "test-platform", platform = true, note = "test")
    static final class PlatformRule extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of(rule("test.Platform", List.of()));
        }
    }

    /** Takes rules from sets of two libraries and names a library of its own. */
    @LibraryVersions(library = "test-aggregator", note = "test")
    static final class LibraryAggregator extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return Stream.of(Versioned.class, PlatformRule.class)
                    .flatMap(set -> RuleSets.rulesOf(set).stream())
                    .toList();
        }
    }

    @Test
    void readsTheLibraryOfARuleFromTheSetThatDeclaresIt() {
        final List<IDetectionRule<Object>> rules = RuleSets.rulesOf(LibraryAggregator.class);
        // the aggregator's own library does not override the one each rule's set declares
        assertThat(rules)
                .extracting(RuleSets::libraryOf)
                .containsExactly(Optional.of("test-lib"), Optional.of("test-platform"));
        assertThat(RuleSets.versionsOfRule(rules.get(1)).platform()).isTrue();
        assertThat(RuleSets.declaredLibraries()).contains("test-lib", "test-platform");
        assertThat(RuleSets.libraryOf(RuleSets.rulesOf(OwnRule.class).get(0))).isEmpty();
    }

    @LibraryVersions(library = "test-mixed", note = "test")
    static final class MixedAsLibrary extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    @LibraryVersions(library = "test-mixed", platform = true, note = "test")
    static final class MixedAsPlatform extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    @Test
    void rejectsAnIdDeclaredAsBothALibraryAndAPlatform() {
        RuleSets.rulesOf(MixedAsLibrary.class);
        assertThatThrownBy(() -> RuleSets.rulesOf(MixedAsPlatform.class))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("'test-mixed' as a platform")
                .hasMessageContaining(MixedAsLibrary.class.getName());
    }
}
