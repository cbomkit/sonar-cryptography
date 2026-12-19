/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.tuple;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CertificateExtensions;
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import java.nio.file.Path;
import java.util.Date;
import java.util.List;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;

public class CBOMTest {
  @ParameterizedTest
  @EnumSource(value = Version.class, names = {"VERSION_16", "VERSION_17"})
  void retainsTheSelectedSpecWhenSerializingParsingAndWriting(
      Version version, @TempDir Path directory) throws Exception {
    CBOMOptions options = CBOMOptions.builder().specVersion(version).build();
    Certificate certificate = Certificate.builder(new DetectionLocation("leaf.crt"))
                                  .extensions(CertificateExtensions.builder()
                                          .addExtension("1.2.3.4", "example")
                                          .addExtension("vendorFlag", null)
                                          .build())
                                  .build();
    CBOMOutputFile output =
        new CBOMOutputFileFactory(options.toBuilder().projectDirectory(directory).build())
            .createOutputFormat(List.of(certificate,
                new AES(KeyWrap.class, new DetectionLocation("App.java", 1, 0)),
                new TLS(new NamedGroup("x25519", new DetectionLocation("App.java", 2, 0)))));
    CBOM cbom = new CBOM(output.getBom());
    JsonNode report = cbom.toJSON();
    assertThat(report.path("specVersion").asText()).isEqualTo(version.getVersionString());
    assertThat(report.findValuesAsText("primitive"))
        .containsExactly(version == Version.VERSION_16 ? "other" : "key-wrap");
    assertThat(report.findValues("tlsGroups")).hasSize(version == Version.VERSION_16 ? 0 : 1);
    if (version == Version.VERSION_17) {
      assertThat(report.findValuesAsText("customExtensionName"))
          .containsExactly("1.2.3.4", "vendorFlag");
      assertThat(report.findValuesAsText("customExtensionValue")).containsExactly("example");
    } else {
      assertThat(report.findValues("certificateExtensions")).isEmpty();
    }

    CBOM parsed = CBOM.formJSON(report);
    Path file = directory.resolve("report.json");
    parsed.write(file.toString());
    JsonNode saved = new ObjectMapper().readTree(file.toFile());
    assertThat(saved.path("specVersion").asText()).isEqualTo(version.getVersionString());
    assertThat(saved.required("components")).isEqualTo(report.required("components"));
    assertThat(new JsonParser().validate(saved, version)).isEmpty();
  }

  @Test
  void roundTrips17CertificateAndMaterialFieldsAndFiltersThemFor16(@TempDir Path directory)
      throws Exception {
    ObjectMapper json = new ObjectMapper();
    JsonNode input = json.readTree("""
                        {
                          "bomFormat":"CycloneDX","specVersion":"1.7","version":1,
                          "components":[
                            {"type":"cryptographic-asset","name":"leaf","cryptoProperties":{
                              "assetType":"certificate","certificateProperties":{
                                "subjectName":"CN=example.org","serialNumber":"01AB",
                                "fingerprint":{"alg":"SHA-256","content":"%s"},
                                "certificateFileExtension":"cer",
                                "certificateExtensions":[
                                  {"commonExtensionName":"keyUsage","commonExtensionValue":"digitalSignature"},
                                  {"customExtensionName":"example","customExtensionValue":"custom"}
                                ],
                                "certificateState":[{"state":"revoked","reason":"superseded"},{"name":"archived"}],
                                "creationDate":"2025-01-01T12:00:00Z",
                                "activationDate":"2025-01-02T12:00:00Z",
                                "deactivationDate":"2025-02-01T12:00:00Z",
                                "revocationDate":"2025-02-02T12:00:00Z",
                                "destructionDate":"2025-02-03T12:00:00Z"
                              }
                            }},
                            {"type":"cryptographic-asset","name":"key","cryptoProperties":{
                              "assetType":"related-crypto-material","relatedCryptoMaterialProperties":{
                                "type":"public-key","fingerprint":{"alg":"SHA-384","content":"%s"}
                              }
                            }}
                          ]
                        }
                        """.formatted("ab".repeat(32), "cd".repeat(48)));
    JsonParser validator = new JsonParser();
    assertThat(validator.validate(input, Version.VERSION_17)).isEmpty();
    CBOM parsed = CBOM.formJSON(input);
    assertThat(parsed.toJSON().required("components")).isEqualTo(input.required("components"));
    Path file = directory.resolve("certificates.json");
    parsed.write(file.toString());
    JsonNode saved = json.readTree(file.toFile());
    assertThat(saved.required("components")).isEqualTo(input.required("components"));
    assertThat(validator.validate(saved, Version.VERSION_17)).isEmpty();

    JsonNode legacy =
        BomGeneratorFactory.createJson(Version.VERSION_16, parsed.cycloneDXbom()).toJsonNode();
    assertThat(validator.validate(legacy, Version.VERSION_16)).isEmpty();
    assertThat(legacy.findValue("certificateProperties"))
        .isEqualTo(json.createObjectNode().put("subjectName", "CN=example.org"));
    assertThat(legacy.findValue("relatedCryptoMaterialProperties"))
        .isEqualTo(json.createObjectNode().put("type", "public-key"));
  }

  @ParameterizedTest
  @ValueSource(booleans = {true, false})
  void preservesKnownCertificateFieldsAndIgnoresUnknownExtensionKeys(boolean explicitVersion)
      throws Exception {
    ObjectMapper json = new ObjectMapper();
    var input = json.createObjectNode();
    if (explicitVersion) {
      input.put("specVersion", "1.7");
    }
    input.set("components", json.readTree("""
                        [{"type":"cryptographic-asset","name":"leaf","cryptoProperties":{
                          "assetType":"certificate","certificateProperties":{
                            "subjectName":"CN=x","serialNumber":"01AB",
                            "certificateExtensions":[
                              {"commonExtensionName":"keyUsage","commonExtensionValue":"digitalSignature","critical":true}
                            ]
                          }
                        }}]
                        """));
    JsonNode saved = CBOM.formJSON(input).toJSON();
    assertThat(saved.required("specVersion").asText()).isEqualTo("1.7");
    JsonNode certificate = saved.findValue("certificateProperties");
    assertThat(certificate.required("serialNumber").asText()).isEqualTo("01AB");
    assertThat(certificate.required("certificateExtensions")).isEqualTo(json.readTree("""
                                [{"commonExtensionName":"keyUsage","commonExtensionValue":"digitalSignature"}]
                                """));
    assertThat(new JsonParser().validate(saved, Version.VERSION_17)).isEmpty();
  }

  @Test
  void doesNotRelabelAnUnsupportedDocumentWithTheDefaultVersion() throws Exception {
    CBOM parsed = CBOM.formJSON(new ObjectMapper().createObjectNode().put("specVersion", "1.5"));
    assertThatThrownBy(parsed::toJSON)
        .isInstanceOf(IllegalArgumentException.class)
        .hasMessageContaining("1.5");
  }

  @Test
  void refusesToMergeDifferentVersionsBeforeAddingComponents() throws Exception {
    CBOM latest = new CBOM(new Bom());
    CBOMOptions options = CBOMOptions.builder().specVersion(Version.VERSION_16).build();
    CBOMOutputFile output = new CBOMOutputFileFactory(options).createOutputFormat(
        List.of(new AES(new DetectionLocation("App.java", 1, 0))));
    CBOM legacy = new CBOM(output.getBom());
    assertThatThrownBy(() -> latest.merge(legacy)).isInstanceOf(IllegalArgumentException.class);
    assertThat(latest.toJSON().path("specVersion").asText()).isEqualTo("1.7");
    assertThat(latest.cycloneDXbom().getComponents()).isNull();
  }

  @Test
  void testMergeAddMetadata() {
    Bom bom = new Bom();
    CBOM cbom = new CBOM(bom);
    cbom.addMetadata("https://github.com/keycloak/keycloak", "main",
        "9c2825eb0e64aa7ea40b8dc3605d37046f6a24cb", "core");
    Metadata metadata = cbom.cycloneDXbom().getMetadata();
    assertThat(metadata).isNotNull();
    assertThat(metadata.getTimestamp()).isNotNull();
    assertThat(metadata.getToolChoice()).isNotNull();
    assertThat(metadata.getToolChoice().getServices()).isNotNull();
    assertThat(metadata.getToolChoice().getServices()).hasSize(1);

    Service service = metadata.getToolChoice().getServices().getFirst();
    assertThat(service.getName()).isEqualTo("CBOMkit");
    assertThat(service.getProvider()).isNotNull();
    assertThat(service.getProvider().getName()).isEqualTo("PQCA");

    List<Property> properties = metadata.getProperties();
    assertThat(properties).hasSize(4);
    assertThat(properties)
        .extracting("name", "value")
        .contains(tuple("gitUrl", "https://github.com/keycloak/keycloak"));
    assertThat(properties).extracting("name", "value").contains(tuple("revision", "main"));
    assertThat(properties)
        .extracting("name", "value")
        .contains(tuple("commit", "9c2825eb0e64aa7ea40b8dc3605d37046f6a24cb"));
    assertThat(properties).extracting("name", "value").contains(tuple("subfolder", "core"));
    assertThat(metadata.getComponent()).isNull();
  }

  @Test
  void addMetadataKeepsWhatTheScannerWrote() throws Exception {
    // A scanner's CBOM names its tool, its lifecycle phase and the software it describes.
    CBOMOutputFile output = new CBOMOutputFileFactory(
        CBOMOptions.builder().subject(new PackageURL("pkg:generic/app@1.0")).build())
                                .createOutputFormat(List.of());
    output.add(List.of(new AES(new DetectionLocation("App.java", 1, 0, List.of(), "test"))));
    CBOM cbom = new CBOM(output.getBom());
    Date scanned = cbom.cycloneDXbom().getMetadata().getTimestamp();

    cbom.addMetadata("https://github.com/keycloak/keycloak", "main", null, null);

    // CBOMkit is named beside the scanner, and the scanner's statements are kept.
    Metadata metadata = cbom.cycloneDXbom().getMetadata();
    assertThat(metadata.getTimestamp()).isSameAs(scanned);
    assertThat(metadata.getToolChoice().getServices())
        .extracting(Service::getName)
        .containsExactly("Sonar Cryptography Plugin", "CBOMkit");
    assertThat(metadata.getLifecycles().getLifecycleChoice())
        .extracting(LifecycleChoice::getPhase)
        .containsExactly(LifecycleChoice.Phase.BUILD);
    assertThat(metadata.getComponent().getPurl()).isEqualTo("pkg:generic/app@1.0");
    assertThat(cbom.cycloneDXbom().getCompositions()).hasSize(1);
    assertThat(cbom.cycloneDXbom().getComponents()).extracting("name").containsExactly("AES");
  }

  @Test
  void addMetadataKeepsTheConfiguredCbomkitVersionWithoutAddingASecondEntry() {
    CBOMOptions options =
        CBOMOptions.builder().tool(new CBOMOptions.Tool("CBOMkit", "PQCA", "1.2.3")).build();
    CBOM cbom = new CBOM(new CBOMOutputFileFactory(options).createOutputFormat(List.of()).getBom());

    cbom.addMetadata(null, null, null, null);
    cbom.addMetadata(null, null, null, null);

    assertThat(cbom.cycloneDXbom().getMetadata().getToolChoice().getServices())
        .extracting(
            Service::getName, service -> service.getProvider().getName(), Service::getVersion)
        .containsExactly(tuple("CBOMkit", "PQCA", "1.2.3"));
  }

  @Test
  void addMetadataTwiceReplacesTheRepositoryInformation() {
    CBOM cbom = new CBOM(new Bom());
    cbom.addMetadata("https://github.com/a/a", "main", "1111", "core");
    cbom.addMetadata("https://github.com/b/b", null, "2222", null);

    // Each property and the CBOMkit tool appear once; unsupplied values are kept.
    Metadata metadata = cbom.cycloneDXbom().getMetadata();
    assertThat(metadata.getProperties())
        .extracting("name", "value")
        .containsExactlyInAnyOrder(tuple("gitUrl", "https://github.com/b/b"),
            tuple("revision", "main"), tuple("commit", "2222"), tuple("subfolder", "core"));
    assertThat(metadata.getToolChoice().getServices())
        .extracting(Service::getName)
        .containsExactly("CBOMkit");
    assertThat(metadata.getComponent()).isNull();
    assertThat(cbom.cycloneDXbom().getCompositions()).isNull();
  }

  private static Component component(String ref, String location, int line) {
    final Occurrence occurrence = new Occurrence();
    occurrence.setLocation(location);
    occurrence.setLine(line);
    final Evidence evidence = new Evidence();
    evidence.setOccurrences(new ArrayList<>(List.of(occurrence)));
    final Component component = new Component();
    component.setName(ref);
    component.setBomRef(ref);
    component.setEvidence(evidence);
    return component;
  }

  private static Dependency dependency(String ref, String... dependsOn) {
    final Dependency dependency = new Dependency(ref);
    for (String child : dependsOn) {
      dependency.addDependency(new Dependency(child));
    }
    return dependency;
  }

  @Test
  void testMerge() {
    final Bom bom1 = new Bom();
    bom1.addComponent(component("c11", "a.py", 1));
    bom1.addComponent(component("c12", "a.py", 2));
    bom1.addDependency(dependency("c11", "c12"));
    final CBOM cbom1 = new CBOM(bom1);

    final Bom bom2 = new Bom();
    bom2.addComponent(component("c21", "b.py", 1));
    bom2.addComponent(component("c22", "b.py", 2));
    bom2.addComponent(component("c11", "b.py", 3)); // same asset, found elsewhere
    bom2.addComponent(component("c12", "a.py", 2)); // same asset, same place
    bom2.addDependency(dependency("c21", "c22"));
    bom2.addDependency(dependency("c11", "c12", "c21"));

    cbom1.merge(new CBOM(bom2));

    final Bom merged = cbom1.cycloneDXbom();
    assertThat(merged.getComponents())
        .extracting(Component::getBomRef)
        .containsExactly("c11", "c12", "c21", "c22");
    assertThat(merged.getComponents().get(0).getEvidence().getOccurrences())
        .extracting(Occurrence::getLocation, Occurrence::getLine)
        .containsExactly(tuple("a.py", 1), tuple("b.py", 3));
    assertThat(merged.getComponents().get(1).getEvidence().getOccurrences()).hasSize(1);
    assertThat(cbom1.getNumberOfFindings()).isEqualTo(5);

    assertThat(merged.getDependencies())
        .extracting(Dependency::getRef)
        .containsExactly("c11", "c21");
    assertThat(merged.getDependencies().get(0).getDependencies())
        .extracting(Dependency::getRef)
        .containsExactly("c12", "c21");
    assertThat(bom2.getComponents()).hasSize(4);
  }

  @Test
  void testMergeIntoEmptyDoesNotShareLists() {
    final CBOM empty = new CBOM(new Bom());
    final Bom other = new Bom();
    other.addComponent(component("c", "a.py", 1));
    empty.merge(new CBOM(other));
    empty.cycloneDXbom().addComponent(component("d", "a.py", 2));
    assertThat(other.getComponents()).hasSize(1);
  }

  @Test
  void mergesOccurrencesIntoAComponentWithoutEvidence() {
    final Bom bom = new Bom();
    final Component bare = new Component();
    bare.setName("c");
    bare.setBomRef("c");
    bom.addComponent(bare);
    final CBOM cbom = new CBOM(bom);
    assertThat(cbom.getNumberOfFindings()).isZero();

    final Bom other = new Bom();
    other.addComponent(component("c", "a.py", 1));
    cbom.merge(new CBOM(other));

    assertThat(cbom.cycloneDXbom().getComponents()).containsExactly(bare);
    assertThat(cbom.getNumberOfFindings()).isEqualTo(1);
  }

  @Test
  void mergesComponentsThatHaveNoReference() {
    final Bom bom = new Bom();
    bom.addComponent(component(null, "a.py", 1));
    final CBOM cbom = new CBOM(bom);
    final Bom other = new Bom();
    other.addComponent(component(null, "b.py", 1));
    other.addComponent(component(null, "c.py", 1));

    cbom.merge(new CBOM(other));

    assertThat(cbom.cycloneDXbom().getComponents()).hasSize(3);
  }
}
