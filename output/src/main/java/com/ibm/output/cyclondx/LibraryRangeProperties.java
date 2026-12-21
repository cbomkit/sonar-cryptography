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
package com.ibm.output.cyclondx;

import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;

/**
 * Writes the library ranges of a component's findings as {@code cbomkit:library} properties, e.g.
 * {@code bcprov@[1.84,)}. CycloneDX has no properties on an occurrence, so the component lists the
 * range of each of its findings once, and {@value #ANY_RELEASE} if a platform rule, whose findings
 * record no range, found it too. Only detection locations supply this property, so a component
 * found only by platform rules has no library property.
 */
public final class LibraryRangeProperties {

    public static final String PROPERTY_NAME = "cbomkit:library";
    public static final String ANY_RELEASE = "*";

    @Nonnull private final Map<String, Set<String>> valuesByComponent = new HashMap<>();

    void observe(@Nonnull String componentId, @Nonnull DetectionLocation location) {
        valuesByComponent
                .computeIfAbsent(componentId, id -> new LinkedHashSet<>())
                .add(location.libraryRangeIfAny().map(LibraryRange::notation).orElse(ANY_RELEASE));
    }

    void merge(@Nonnull String kept, @Nonnull String previous) {
        valuesByComponent.get(kept).addAll(valuesByComponent.remove(previous));
    }

    void writeTo(@Nonnull String componentId, @Nonnull Component component) {
        final Set<String> values = valuesByComponent.getOrDefault(componentId, Set.of());
        final boolean hasRange = !values.stream().allMatch(ANY_RELEASE::equals);
        if (!hasRange && component.getProperties() == null) {
            return;
        }
        final List<Property> properties =
                component.getProperties() == null
                        ? new ArrayList<>()
                        : new ArrayList<>(component.getProperties());
        properties.removeIf(property -> PROPERTY_NAME.equals(property.getName()));
        if (hasRange) {
            for (String value : values) {
                properties.add(new Property(PROPERTY_NAME, value));
            }
        }
        component.setProperties(properties.isEmpty() ? null : properties);
    }
}
