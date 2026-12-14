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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.engine.rule.version.Version;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.api.Startable;
import org.sonar.api.config.internal.MapSettings;
import org.sonar.api.scanner.ScannerSide;
import org.sonar.api.utils.MessageException;
import org.sonarsource.api.sonarlint.SonarLintSide;

class LibrarySelectionInitializerTest {

    @LibraryVersions(library = "initializer-test", since = "1.0", note = "test")
    static final class Declaring extends DetectionRuleSet<Object> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Object>> buildRules() {
            return List.of();
        }
    }

    private int builds = 0;

    @AfterEach
    void selectEveryRuleAgain() {
        LibrarySelections.reset();
    }

    @Test
    void selectsTheConfiguredReleasesForTheAnalysis() {
        final LibrarySelectionInitializer initializer =
                initializer("initializer-test@1.2, initializer-test-other@3");
        assertThatThrownBy(initializer::start).hasMessageContaining("initializer-test-other");

        final LibrarySelectionInitializer valid = initializer("initializer-test@1.2");
        valid.start();
        assertThat(builds).isEqualTo(2);
        assertThat(LibrarySelections.current(Object.class).releaseOf("initializer-test"))
                .contains(Version.of("1.2"));

        valid.stop();
        assertThat(LibrarySelections.current(Object.class).isAll()).isTrue();
    }

    @Test
    void selectsEveryRuleWithoutSetting() {
        final LibrarySelectionInitializer initializer = initializer(" ");
        initializer.start();
        assertThat(LibrarySelections.current(Object.class).isAll()).isTrue();
        assertThat(builds).isZero();
    }

    @Test
    void stopsTheAnalysisOnAnInvalidSetting() {
        assertThatThrownBy(() -> initializer("bcprv@1.81").start())
                .isInstanceOf(MessageException.class)
                .hasMessageContaining(Constants.LIBRARIES)
                .hasMessageContaining("bcprv");
        assertThat(LibrarySelections.current(Object.class).isAll()).isTrue();
    }

    @Test
    void isStartedBeforeAnySensorRuns() {
        // a sensor, even a project sensor in the PRE phase, runs after the language sensors;
        // the scanner and SonarLint start a Startable component of their containers before
        assertThat(Startable.class).isAssignableFrom(LibrarySelectionInitializer.class);
        assertThat(LibrarySelectionInitializer.class.getAnnotation(ScannerSide.class)).isNotNull();
        assertThat(LibrarySelectionInitializer.class.getAnnotation(SonarLintSide.class).lifespan())
                .isEqualTo(SonarLintSide.SINGLE_ANALYSIS);
    }

    @Nonnull
    private LibrarySelectionInitializer initializer(@Nonnull String setting) {
        final MapSettings settings = new MapSettings();
        settings.setProperty(Constants.LIBRARIES, setting);
        final ScannerRegistration scanner =
                new ScannerRegistration(
                        List.of(),
                        List::of,
                        () -> {},
                        Optional::empty,
                        () -> {
                            builds++;
                            RuleSets.rulesOf(Declaring.class);
                        });
        return new LibrarySelectionInitializer(
                settings.asConfig(),
                List.of(new LanguageRegistration(List.of(), () -> Optional.of(scanner))));
    }
}
