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
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.generators.json.BomJsonGenerator;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.OrganizationalEntity;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.metadata.ToolInformation;
import org.pqca.errors.CBOMSerializationFailed;

public record CBOM(@Nonnull Bom cycloneDXbom) {
  private static final String ACTION_NAME = "CBOMkit";
  private static final String ACTION_ORG = "PQCA";

  public void merge(@Nullable CBOM other) {
    if (other == null || other.cycloneDXbom() == null) {
      return;
    }
    if (specVersion() != other.specVersion()) {
      throw new IllegalArgumentException("Cannot merge different CycloneDX versions");
    }
    final List<Component> theirs = other.cycloneDXbom().getComponents();
    if (theirs != null && !theirs.isEmpty()) {
      final List<Component> components =
          new ArrayList<>(Objects.requireNonNullElse(cycloneDXbom.getComponents(), List.of()));
      final Map<String, Component> byRef = new HashMap<>();
      components.stream()
          .filter(c -> c.getBomRef() != null)
          .forEach(c -> byRef.putIfAbsent(c.getBomRef(), c));
      for (Component component : theirs) {
        final Component existing =
            component.getBomRef() == null ? null : byRef.get(component.getBomRef());
        if (existing == null) {
          components.add(component);
          if (component.getBomRef() != null) {
            byRef.put(component.getBomRef(), component);
          }
        } else {
          addOccurrences(existing, component);
        }
      }
      cycloneDXbom.setComponents(components);
    }
    final List<Dependency> theirDependencies = other.cycloneDXbom().getDependencies();
    if (theirDependencies != null && !theirDependencies.isEmpty()) {
      final List<Dependency> dependencies =
          new ArrayList<>(Objects.requireNonNullElse(cycloneDXbom.getDependencies(), List.of()));
      final Map<String, Dependency> byRef = new HashMap<>();
      dependencies.forEach(d -> byRef.putIfAbsent(d.getRef(), d));
      for (Dependency dependency : theirDependencies) {
        final Dependency existing = byRef.get(dependency.getRef());
        if (existing == null) {
          dependencies.add(dependency);
          byRef.put(dependency.getRef(), dependency);
        } else if (dependency.getDependencies() != null) {
          // ignore ref already present
          dependency.getDependencies().forEach(
              d -> existing.addDependency(new Dependency(d.getRef())));
        }
      }
      cycloneDXbom.setDependencies(dependencies);
    }
  }

  private static void addOccurrences(@Nonnull Component into, @Nonnull Component from) {
    final Evidence source = from.getEvidence();
    if (source == null || source.getOccurrences() == null) {
      return;
    }
    Evidence target = into.getEvidence();
    if (target == null) {
      target = new Evidence();
      into.setEvidence(target);
    }
    final List<Occurrence> occurrences =
        new ArrayList<>(Objects.requireNonNullElse(target.getOccurrences(), List.of()));
    final Set<List<Object>> seen = new HashSet<>();
    occurrences.forEach(o -> seen.add(occurrenceKey(o)));
    for (Occurrence occurrence : source.getOccurrences()) {
      if (seen.add(occurrenceKey(occurrence))) {
        occurrences.add(occurrence);
      }
    }
    target.setOccurrences(occurrences);
  }

  private static List<Object> occurrenceKey(@Nonnull Occurrence o) {
    return Arrays.asList(o.getLocation(), o.getLine(), o.getOffset());
  }

  public static @Nonnull CBOM formJSON(@Nonnull JsonNode jsonNode) throws CBOMSerializationFailed {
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
    return CBOMOptions.supportedVersion(version).orElseThrow(
        () -> new IllegalArgumentException("Unsupported CycloneDX version: " + version));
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

  /**
   * Adds the repository a scan read to the metadata the scanner wrote, which is kept: its tool,
   * lifecycle phase and subject.
   */
  public void addMetadata(@Nullable String gitUrl, @Nullable String revision,
      @Nullable String commit, @Nullable String subFolder) {
    if (cycloneDXbom == null) {
      return;
    }

    // Keep what the scanner stated about the document.
    Metadata metadata = cycloneDXbom.getMetadata();
    if (metadata == null) {
      metadata = new Metadata();
      cycloneDXbom.setMetadata(metadata);
    }
    if (metadata.getTimestamp() == null) {
      metadata.setTimestamp(new Date());
    }

    // Name CBOMkit beside the scanner that produced this CBOM.
    ToolInformation scannerInfo = metadata.getToolChoice();
    if (scannerInfo == null) {
      scannerInfo = new ToolInformation();
      metadata.setToolChoice(scannerInfo);
    }
    final List<Service> services = new ArrayList<>();
    if (scannerInfo.getServices() != null) {
      services.addAll(scannerInfo.getServices());
    }
    if (services.stream().noneMatch(CBOM::isAction)) {
      final Service actionService = new Service();
      actionService.setName(ACTION_NAME);
      final OrganizationalEntity organization = new OrganizationalEntity();
      organization.setName(ACTION_ORG);
      actionService.setProvider(organization);
      services.add(actionService);
    }
    scannerInfo.setServices(services);

    // Record the repository information supplied by the caller, once per name.
    setProperty(metadata, "gitUrl", gitUrl);
    setProperty(metadata, "revision", revision);
    setProperty(metadata, "commit", commit);
    setProperty(metadata, "subfolder", subFolder);
  }

  private static boolean isAction(@Nonnull Service service) {
    return ACTION_NAME.equals(service.getName()) && service.getProvider() != null
        && ACTION_ORG.equals(service.getProvider().getName());
  }

  private static void setProperty(
      @Nonnull Metadata metadata, @Nonnull String name, @Nullable String value) {
    if (value == null) {
      return;
    }
    final List<Property> properties = new ArrayList<>();
    if (metadata.getProperties() != null) {
      properties.addAll(metadata.getProperties());
    }
    properties.removeIf(property -> name.equals(property.getName()));
    properties.add(new Property(name, value));
    metadata.setProperties(properties);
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
    return cycloneDXbom.getComponents()
        .stream()
        .map(Component::getEvidence)
        .filter(Objects::nonNull)
        .map(Evidence::getOccurrences)
        .filter(Objects::nonNull)
        .mapToInt(List::size)
        .sum();
  }
}
