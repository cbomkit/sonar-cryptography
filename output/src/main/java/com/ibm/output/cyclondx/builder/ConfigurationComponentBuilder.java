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
package com.ibm.output.cyclondx.builder;

import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.Configuration.Setting;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.data.ComponentData;
import org.cyclonedx.model.component.data.ComponentData.ComponentDataType;
import org.cyclonedx.model.component.data.Content;
import org.cyclonedx.model.component.evidence.Occurrence;

/**
 * Builds the {@code data} component of a configuration, which CycloneDX provides for "parameters or
 * settings that may be used by other components".
 *
 * <p>The component is named by the file path. It holds one {@code data} entry of type {@code
 * configuration}, named by the format, e.g. {@code openssl}. Each setting is a property of its
 * {@code contents}, named by {@link Setting#qualifiedKey()}, e.g. {@code
 * system_default_sect:MinProtocol}, whose value is the value as written. The properties follow the
 * order of the settings, and a setting listed twice is written once.
 */
public class ConfigurationComponentBuilder implements IConfigurationComponentBuilder {

    @Nonnull private final Component component;

    protected ConfigurationComponentBuilder() {
        this.component = new Component();
        this.component.setBomRef(UUID.randomUUID().toString());
    }

    private ConfigurationComponentBuilder(@Nonnull Component component) {
        this.component = component;
    }

    @Nonnull
    public static IConfigurationComponentBuilder create() {
        return new ConfigurationComponentBuilder();
    }

    @Nonnull
    @Override
    public IConfigurationComponentBuilder configuration(@Nullable Configuration configuration) {
        if (configuration == null) {
            return new ConfigurationComponentBuilder(component);
        }

        // Name the file by its path, which tells two configurations apart.
        this.component.setName(configuration.asString());

        final List<Property> properties = new ArrayList<>();
        for (Setting setting : configuration.getSettings()) {
            final Property property = new Property(setting.qualifiedKey(), setting.value());
            if (!properties.contains(property)) {
                properties.add(property);
            }
        }
        final ComponentData data = new ComponentData();
        data.setType(ComponentDataType.CONFIGURATION);
        data.setName(configuration.getFormat());
        if (!properties.isEmpty()) {
            final Content contents = new Content();
            contents.setProperties(properties);
            data.setContents(contents);
        }
        this.component.setData(List.of(data));
        return new ConfigurationComponentBuilder(component);
    }

    @Nonnull
    @Override
    public IConfigurationComponentBuilder occurrences(@Nullable Occurrence... occurrences) {
        if (occurrences == null) {
            return new ConfigurationComponentBuilder(component);
        }
        final Evidence evidence = new Evidence();
        evidence.setOccurrences(List.of(occurrences));
        this.component.setEvidence(evidence);
        return new ConfigurationComponentBuilder(component);
    }

    @Nonnull
    @Override
    public Component build() {
        this.component.setType(Component.Type.DATA);
        return this.component;
    }
}
