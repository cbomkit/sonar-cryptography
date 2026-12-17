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
package com.ibm.mapper.model;

import java.util.Objects;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;

/**
 * A namespaced CycloneDX component property, e.g. {@code cbomkit:rootPrograms} and {@code Mozilla}.
 */
public record AssetProperty(@Nonnull String name, @Nonnull String value) {
    /** The report derives this property from the library ranges of the asset's occurrences. */
    public static final String LIBRARY = "cbomkit:library";

    private static final Pattern SEGMENT = Pattern.compile("[a-zA-Z0-9_ -]+");

    public AssetProperty {
        Objects.requireNonNull(name, "name");
        Objects.requireNonNull(value, "value");
        if (LIBRARY.equals(name)) {
            throw new IllegalArgumentException(LIBRARY + " is reserved for library ranges");
        }
        if (!name.contains(":")) {
            throw new IllegalArgumentException("A property name must include a namespace: " + name);
        }
        for (String segment : name.split(":", -1)) {
            if (segment.isBlank() || !SEGMENT.matcher(segment).matches()) {
                throw new IllegalArgumentException("Invalid property name: " + name);
            }
        }
    }
}
