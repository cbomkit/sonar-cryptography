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
package org.pqca.scanning;

import jakarta.annotation.Nonnull;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.function.Predicate;

/**
 * Stateless rules that recognize a language's inputs by file name and its modules by build markers.
 */
public abstract class LanguageFiles {
    @Nonnull private final String languageKey;
    @Nonnull private final Predicate<String> inputName;

    protected LanguageFiles(@Nonnull String languageKey, @Nonnull Predicate<String> inputName) {
        this.languageKey = languageKey;
        this.inputName = inputName;
    }

    final boolean accepts(@Nonnull Path file) {
        Path name = file.getFileName();
        return name != null && (isInput(name.toString()) || isArchive(name.toString()));
    }

    /** Text inputs include sources and any metadata consumed by the analyzer. */
    public final boolean isInput(@Nonnull String fileName) {
        return inputName.test(fileName);
    }

    @Nonnull
    protected String languageKey(@Nonnull String fileName) {
        return languageKey;
    }

    /** Archives are supplied separately from the analyzer's text inputs. */
    protected boolean isArchive(@Nonnull String fileName) {
        return false;
    }

    /** Checks the directory for the language's build markers. */
    public boolean isModule(@Nonnull Path directory) {
        return false;
    }

    protected static boolean hasFile(@Nonnull Path directory, @Nonnull String... names) {
        for (String name : names) {
            if (Files.isRegularFile(directory.resolve(name))) {
                return true;
            }
        }
        return false;
    }
}
