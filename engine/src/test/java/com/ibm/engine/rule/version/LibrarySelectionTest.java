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
import java.util.Set;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

class LibrarySelectionTest {

    private static final Set<String> KNOWN = Set.of("bcprov", "other", "jdk");

    @LibraryVersions(library = "bcprov", since = "1.84", note = "test")
    static final class Since184 {}

    @LibraryVersions(library = "bcprov", since = "1.79", until = "1.86", note = "test")
    static final class From179Until186 {}

    @LibraryVersions(library = "other", until = "2.0", note = "test")
    static final class OtherUntil2 {}

    @LibraryVersions(library = "other", note = "test")
    static final class EveryOther {}

    @LibraryVersions(library = "jdk", platform = true, note = "test")
    static final class Platform {}

    @LibraryVersions(library = "jdk", platform = true, since = "17", note = "test")
    static final class PlatformSince17 {}

    static final class Untagged {}

    @Test
    void selectsEveryRuleSetWithoutReleases() {
        for (String empty : new String[] {null, "", "  ", ","}) {
            final LibrarySelection selection = LibrarySelection.parse(empty, KNOWN);
            assertThat(selection.isAll()).isTrue();
            assertThat(selection.selects(RuleSetVersions.of(Since184.class))).isTrue();
            assertThat(selection.selects(RuleSetVersions.of(Platform.class))).isTrue();
            assertThat(selection.selects(RuleSetVersions.of(Untagged.class))).isTrue();
        }
    }

    @Test
    void selectsTheRuleSetsWhoseRangeHoldsTheRelease() {
        final LibrarySelection bc181 = LibrarySelection.parse("bcprov@1.81", KNOWN);
        assertThat(bc181.selects(RuleSetVersions.of(Since184.class))).isFalse();
        assertThat(bc181.selects(RuleSetVersions.of(From179Until186.class))).isTrue();
        // a platform's rule set runs, one for a library not given does not
        assertThat(bc181.selects(RuleSetVersions.of(Platform.class))).isTrue();
        assertThat(bc181.selects(RuleSetVersions.of(OtherUntil2.class))).isFalse();

        final LibrarySelection bc186 = LibrarySelection.parse("bcprov@1.86", KNOWN);
        assertThat(bc186.selects(RuleSetVersions.of(Since184.class))).isTrue();
        // until is exclusive
        assertThat(bc186.selects(RuleSetVersions.of(From179Until186.class))).isFalse();
    }

    @Test
    void skipsARuleSetThatNamesNoLibrary() {
        assertThat(
                        LibrarySelection.parse("bcprov@1.81", KNOWN)
                                .selects(RuleSetVersions.of(Untagged.class)))
                .isFalse();
    }

    @Test
    void selectsAPlatformByItsReleaseOnlyWhenItIsGiven() {
        final LibrarySelection bc181 = LibrarySelection.parse("bcprov@1.81", KNOWN);
        assertThat(bc181.selects(RuleSetVersions.of(PlatformSince17.class))).isTrue();

        assertThat(
                        LibrarySelection.parse("jdk@11", KNOWN)
                                .selects(RuleSetVersions.of(PlatformSince17.class)))
                .isFalse();
        assertThat(
                        LibrarySelection.parse("jdk@21", KNOWN)
                                .selects(RuleSetVersions.of(PlatformSince17.class)))
                .isTrue();
    }

    @Test
    void readsSeveralLibraries() {
        final LibrarySelection selection =
                LibrarySelection.parse(" bcprov@1.86 , other@2.1 ", KNOWN);
        assertThat(selection.releaseOf("bcprov")).contains(Version.of("1.86"));
        assertThat(selection.releaseOf("other")).contains(Version.of("2.1"));
        assertThat(LibrarySelection.parse("other@v2.1", KNOWN).releaseOf("other"))
                .contains(Version.of("2.1"));
        assertThat(selection.selects(RuleSetVersions.of(OtherUntil2.class))).isFalse();
        // a rule set for every release of a library still needs that library to be given
        assertThat(selection.selects(RuleSetVersions.of(EveryOther.class))).isTrue();
        assertThat(
                        LibrarySelection.parse("bcprov@1.86", KNOWN)
                                .selects(RuleSetVersions.of(EveryOther.class)))
                .isFalse();
        assertThat(LibrarySelection.parse("other@1.0, bcprov@1.86", KNOWN).toString())
                .isEqualTo("other@1.0,bcprov@1.86");
    }

    @Test
    void holdsASelectionPerLanguage() {
        final LibrarySelection bc181 = LibrarySelection.parse("bcprov@1.81", KNOWN);
        final LibrarySelection bc186 = LibrarySelection.parse("bcprov@1.86", KNOWN);
        try {
            LibrarySelections.set(bc181);
            LibrarySelections.set(String.class, bc186);
            assertThat(LibrarySelections.current(String.class)).isSameAs(bc186);
            assertThat(LibrarySelections.current(Integer.class)).isSameAs(bc181);

            LibrarySelections.reset(String.class);
            assertThat(LibrarySelections.current(String.class)).isSameAs(bc181);
        } finally {
            LibrarySelections.reset();
        }
        assertThat(LibrarySelections.current(String.class).isAll()).isTrue();
    }

    @Test
    void rejectsWhatItCannotReadSoNoRuleRunsUnnoticed() {
        assertThatThrownBy(() -> LibrarySelection.parse("bcprv@1.81", KNOWN))
                .hasMessageContaining("Unknown library 'bcprv'")
                .hasMessageContaining("bcprov");
        assertThatThrownBy(() -> LibrarySelection.parse("bcprov", KNOWN))
                .hasMessageContaining("library@version");
        assertThatThrownBy(() -> LibrarySelection.parse("bcprov@", KNOWN))
                .hasMessageContaining("library@version");
        assertThatThrownBy(() -> LibrarySelection.parse("@1.81", KNOWN))
                .hasMessageContaining("library@version");
        assertThatThrownBy(() -> LibrarySelection.parse("bcprov@1.81@2", KNOWN))
                .hasMessageContaining("library@version");
        assertThatThrownBy(() -> LibrarySelection.parse("bcprov@1.81-rc1", KNOWN))
                .hasMessageContaining("1.81-rc1");
        assertThatThrownBy(() -> LibrarySelection.parse("bcprov@1.81,bcprov@1.86", KNOWN))
                .hasMessageContaining("more than one release");
    }

    @LibraryVersions(library = "declared-by-a-built-set", since = "1.0", note = "test")
    static final class Declaring extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    @Test
    void acceptsTheLibrariesBuiltRuleSetsDeclare() {
        assertThatThrownBy(() -> LibrarySelection.parse("declared-by-a-built-set@1.0"))
                .hasMessageContaining("Unknown library");
        // once a set naming the library is built, its id is known
        RuleSets.rulesOf(Declaring.class);
        assertThat(RuleSets.declaredLibraries()).contains("declared-by-a-built-set");
        assertThat(
                        LibrarySelection.parse("declared-by-a-built-set@1.0")
                                .releaseOf("declared-by-a-built-set"))
                .contains(Version.of("1.0"));
    }

    @Test
    void writesARangeInTheNotationOfTheAnnotation() {
        assertThat(LibraryRange.of(RuleSetVersions.of(Since184.class)).orElseThrow().notation())
                .isEqualTo("bcprov@[1.84,)");
        assertThat(
                        LibraryRange.of(RuleSetVersions.of(From179Until186.class))
                                .orElseThrow()
                                .notation())
                .isEqualTo("bcprov@[1.79,1.86)");
        assertThat(LibraryRange.of(RuleSetVersions.of(OtherUntil2.class)).orElseThrow().notation())
                .isEqualTo("other@(,2.0)");
        assertThat(LibraryRange.of(RuleSetVersions.of(EveryOther.class)).orElseThrow().notation())
                .isEqualTo("other@*");
        // a platform's findings record no range, as findings of a rule for no library did
        assertThat(LibraryRange.of(RuleSetVersions.of(Platform.class))).isEmpty();
        assertThat(LibraryRange.of(RuleSetVersions.of(PlatformSince17.class))).isEmpty();
        assertThat(LibraryRange.of(RuleSetVersions.of(Untagged.class))).isEmpty();
    }
}
