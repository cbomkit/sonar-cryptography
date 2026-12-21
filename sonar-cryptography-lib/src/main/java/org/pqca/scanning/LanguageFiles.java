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
import java.io.File;
import java.util.function.Predicate;

/** Stateless rules for recognizing a language's inputs and module boundaries. */
public abstract class LanguageFiles {
    private final String languageKey;
    private final Predicate<String> inputName;

    protected LanguageFiles(@Nonnull String languageKey, @Nonnull Predicate<String> inputName) {
        this.languageKey = languageKey;
        this.inputName = inputName;
    }

    final boolean accepts(@Nonnull File file) {
        return isInputFile(file) || isArchive(file);
    }

    /** Text inputs include sources and any metadata consumed by the analyzer. */
    public final boolean isInputFile(@Nonnull File file) {
        return inputName.test(file.getName());
    }

    @Nonnull
    protected String languageKey(@Nonnull File file) {
        return languageKey;
    }

    /** Archives are supplied separately from the analyzer's text inputs. */
    protected boolean isArchive(@Nonnull File file) {
        return false;
    }

    public boolean isModule(@Nonnull File directory) {
        return false;
    }
}
