/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CryptoProperties17MixIn;
import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.FileWriter;
import java.io.IOException;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.generators.json.BomJsonGenerator;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.pqca.errors.CBOMSerializationFailed;

public record CBOM(@Nonnull Bom cycloneDXbom) {
    public void merge(@Nullable CBOM cbom) {
        // Merge the components and dependencies from an available scan.
        if (cycloneDXbom != null && cbom != null && cbom.cycloneDXbom() != null) {
            if (specVersion() != cbom.specVersion()) {
                throw new IllegalArgumentException("Cannot merge different CycloneDX versions");
            }
            if (cbom.cycloneDXbom().getComponents() != null) {
                if (cycloneDXbom.getComponents() != null) {
                    cycloneDXbom.getComponents().addAll(cbom.cycloneDXbom().getComponents());
                } else {
                    cycloneDXbom.setComponents(cbom.cycloneDXbom().getComponents());
                }
            }

            if (cbom.cycloneDXbom().getDependencies() != null) {
                if (cycloneDXbom.getDependencies() != null) {
                    cycloneDXbom.getDependencies().addAll(cbom.cycloneDXbom().getDependencies());
                } else {
                    cycloneDXbom.setDependencies(cbom.cycloneDXbom().getDependencies());
                }
            }
        }
    }

    public static @Nonnull CBOM formJSON(@Nonnull JsonNode jsonNode)
            throws CBOMSerializationFailed {
        try {
            final ObjectMapper mapper = new ObjectMapper();
            // Read all supported fields even when the caller relies on the default version.
            // Core applies the version filters when writing the selected schema.
            mapper.addMixIn(CryptoProperties.class, CryptoProperties17MixIn.class);
            return new CBOM(mapper.treeToValue(jsonNode, Bom.class));
        } catch (JsonProcessingException e) {
            throw new CBOMSerializationFailed(e);
        }
    }

    /** Caller-created documents without a schema use the same default as scanner output. */
    private Version specVersion() {
        final String version = cycloneDXbom.getSpecVersion();
        if (version == null) {
            return CBOMOptions.DEFAULT.specVersion();
        }
        return CBOMOptions.supportedVersion(version)
                .orElseThrow(() ->
                        new IllegalArgumentException("Unsupported CycloneDX version: " + version));
    }

    public @Nonnull JsonNode toJSON() throws CBOMSerializationFailed {
        try {
            final ObjectMapper mapper = new ObjectMapper();
            final BomJsonGenerator bomGenerator =
                    BomGeneratorFactory.createJson(specVersion(), cycloneDXbom);
            return mapper.readTree(bomGenerator.toJsonString());
        } catch (JsonProcessingException | GeneratorException e) {
            throw new CBOMSerializationFailed(e);
        }
    }

    public void write(@Nonnull String fileName) throws CBOMSerializationFailed {
        final BomJsonGenerator bomGenerator =
                BomGeneratorFactory.createJson(specVersion(), cycloneDXbom);

        try {
            String bomString = bomGenerator.toJsonString();
            if (bomString != null) {
                try (FileWriter writer = new FileWriter(fileName)) {
                    writer.write(bomString);
                }
            }
        } catch (IOException | GeneratorException e) {
            throw new CBOMSerializationFailed(e);
        }
    }

    public int getNumberOfFindings() {
        if (cycloneDXbom == null || cycloneDXbom.getComponents() == null) {
            return 0;
        }
        return cycloneDXbom.getComponents().stream()
                .mapToInt(component -> component.getEvidence().getOccurrences().size())
                .sum();
    }
}
