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
package com.ibm.engine.rule.version;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

class VersionRangeTest {

    @Test
    void comparesComponentsNumerically() {
        assertThat(Version.of("1.10")).isGreaterThan(Version.of("1.9"));
        assertThat(Version.of("1.78.1")).isGreaterThan(Version.of("1.78"));
        assertThat(Version.of("1.81")).isLessThan(Version.of("1.81.1"));
        assertThat(Version.of("21")).isGreaterThan(Version.of("17"));
    }

    @Test
    void treatsMissingTrailingComponentsAsZero() {
        assertThat(Version.of("1.81")).isEqualTo(Version.of("1.81.0"));
        assertThat(Version.of("1.81")).hasSameHashCodeAs(Version.of("1.81.0"));
        assertThat(Version.of("1.81").toString()).isEqualTo("1.81");
    }

    @Test
    void rejectsVersionsItCannotOrder() {
        assertThatThrownBy(() -> Version.of("1.82-rc1"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("1.82-rc1");
        assertThatThrownBy(() -> Version.of("")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> Version.of("v1.2")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rangeIsInclusiveSinceAndExclusiveUntil() {
        final VersionRange range = VersionRange.of("1.79", "1.86");
        assertThat(range.contains(Version.of("1.78.1"))).isFalse();
        assertThat(range.contains(Version.of("1.79"))).isTrue();
        assertThat(range.contains(Version.of("1.85.2"))).isTrue();
        assertThat(range.contains(Version.of("1.86"))).isFalse();
        assertThat(range).hasToString("[1.79, 1.86)");
    }

    @Test
    void openBoundsAcceptEverythingOnThatSide() {
        assertThat(VersionRange.of("1.84", "").contains(Version.of("99"))).isTrue();
        assertThat(VersionRange.of("1.84", "").contains(Version.of("1.83"))).isFalse();
        assertThat(VersionRange.of("", "1.81").contains(Version.of("0.1"))).isTrue();
        assertThat(VersionRange.of("", "1.81").contains(Version.of("1.81"))).isFalse();
        assertThat(VersionRange.ANY.contains(Version.of("1"))).isTrue();
        assertThat(VersionRange.ANY.isUnbounded()).isTrue();
        assertThat(VersionRange.ANY).hasToString("any");
    }

    @Test
    void rejectsEmptyRanges() {
        assertThatThrownBy(() -> VersionRange.of("1.81", "1.81"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Empty version range");
        assertThatThrownBy(() -> VersionRange.of("1.82", "1.81"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    static final class Unannotated extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.81", until = "1.82", note = "moved")
    static final class Annotated extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    @LibraryVersions(library = "bcprov", since = "1.82", until = "1.81")
    static final class Inverted extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    @Test
    void ruleSetWithoutAnnotationAppliesToEveryVersion() {
        final RuleSetVersions versions = RuleSets.versionsOf(Unannotated.class);
        assertThat(versions.isUnrestricted()).isTrue();
        assertThat(versions.libraryId()).isEmpty();
        assertThat(versions.appliesTo("bcprov", Version.of("1.0"))).isTrue();
    }

    @Test
    void readsTheAnnotationOfARuleSet() {
        final RuleSetVersions versions = RuleSets.versionsOf(Annotated.class);
        assertThat(versions.libraryId()).contains("bcprov");
        assertThat(versions.range()).isEqualTo(VersionRange.of("1.81", "1.82"));
        assertThat(versions.note()).isEqualTo("moved");
        assertThat(versions.appliesTo("bcprov", Version.of("1.81"))).isTrue();
        assertThat(versions.appliesTo("bcprov", Version.of("1.82"))).isFalse();
        // a range for one library says nothing about another
        assertThat(versions.appliesTo("jdk", Version.of("21"))).isTrue();
    }

    @Test
    void namesTheRuleSetWhenItsAnnotationIsInvalid() {
        assertThatThrownBy(() -> RuleSets.versionsOf(Inverted.class))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(Inverted.class.getName())
                .hasMessageContaining("Empty version range");
    }
}
