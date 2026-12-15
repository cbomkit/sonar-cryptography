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

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import javax.annotation.Nonnull;

/**
 * The {@link LibrarySelection} of the running analysis. A selection set for a language (by its
 * language-support class) applies to that language only, so scans of different languages can run at
 * the same time with different selections; one set for all languages applies to every language
 * without its own.
 */
public final class LibrarySelections {

    private static volatile LibrarySelection forAll = LibrarySelection.ALL;
    private static final Map<Class<?>, LibrarySelection> BY_LANGUAGE = new ConcurrentHashMap<>();

    private LibrarySelections() {
        // utility
    }

    @Nonnull
    public static LibrarySelection current(@Nonnull Class<?> language) {
        return BY_LANGUAGE.getOrDefault(language, forAll);
    }

    public static void set(@Nonnull LibrarySelection selection) {
        forAll = selection;
    }

    public static void set(@Nonnull Class<?> language, @Nonnull LibrarySelection selection) {
        BY_LANGUAGE.put(language, selection);
    }

    public static void reset() {
        forAll = LibrarySelection.ALL;
    }

    public static void reset(@Nonnull Class<?> language) {
        BY_LANGUAGE.remove(language);
    }
}
