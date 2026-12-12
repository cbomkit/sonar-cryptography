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

import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.Startable;
import org.sonar.api.config.Configuration;
import org.sonar.api.scanner.ScannerSide;
import org.sonar.api.utils.MessageException;
import org.sonarsource.api.sonarlint.SonarLintSide;

/**
 * Sets the {@link LibrarySelection} from {@value Constants#LIBRARIES} for one analysis. A scanner
 * component, not a sensor: the project container starts it before any module sensor runs, and
 * project sensors only run after all of them.
 */
@ScannerSide
@SonarLintSide
public final class LibrarySelectionInitializer implements Startable {

    private static final Logger LOGGER = LoggerFactory.getLogger(LibrarySelectionInitializer.class);

    private final Configuration configuration;
    private final List<LanguageRegistration> modules;

    public LibrarySelectionInitializer(@Nonnull Configuration configuration) {
        this(configuration, GeneratedLanguageModules.MODULES);
    }

    LibrarySelectionInitializer(
            @Nonnull Configuration configuration, @Nonnull List<LanguageRegistration> modules) {
        this.configuration = configuration;
        this.modules = List.copyOf(modules);
    }

    @Override
    public void start() {
        final String setting = configuration.get(Constants.LIBRARIES).orElse(null);
        if (setting != null && !setting.isBlank()) {
            // the selectable libraries are those the built rule sets declare
            LanguageRegistration.availableScanners(modules)
                    .forEach(scanner -> scanner.buildDetectionRules().run());
        }
        LibrarySelections.set(selection(setting));
    }

    @Override
    public void stop() {
        LibrarySelections.reset();
    }

    @Nonnull
    static LibrarySelection selection(@Nullable String setting) {
        final LibrarySelection selection;
        try {
            selection = LibrarySelection.parse(setting);
        } catch (IllegalArgumentException e) {
            throw MessageException.of(
                    "Invalid value for " + Constants.LIBRARIES + ": " + e.getMessage());
        }
        if (!selection.isAll()) {
            LOGGER.info("Detection rules are selected for library releases {}", selection);
        }
        return selection;
    }
}
