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

import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Property;

/**
 * Writes the library ranges of a component's findings as {@code cbomkit:library} properties, e.g.
 * {@code bcprov@[1.84,)}. CycloneDX has no properties on an occurrence, so the component lists the
 * range of each of its findings once.
 */
public final class LibraryRangeProperties {

    public static final String PROPERTY_NAME = "cbomkit:library";

    private LibraryRangeProperties() {
        // utility
    }

    static void add(@Nonnull Component component, @Nonnull DetectionLocation location) {
        location.libraryRangeIfAny().ifPresent(range -> addValue(component, range.notation()));
    }

    static void merge(@Nonnull Component kept, @Nonnull Component incoming) {
        if (incoming.getProperties() == null) {
            return;
        }
        for (Property property : incoming.getProperties()) {
            if (PROPERTY_NAME.equals(property.getName())) {
                addValue(kept, property.getValue());
            }
        }
    }

    private static void addValue(@Nonnull Component component, @Nonnull String value) {
        final List<Property> properties =
                component.getProperties() == null
                        ? new ArrayList<>()
                        : new ArrayList<>(component.getProperties());
        final boolean present =
                properties.stream()
                        .anyMatch(property ->
                                PROPERTY_NAME.equals(property.getName())
                                        && Objects.equals(value, property.getValue()));
        if (!present) {
            final Property property = new Property();
            property.setName(PROPERTY_NAME);
            property.setValue(value);
            properties.add(property);
            component.setProperties(properties);
        }
    }
}
