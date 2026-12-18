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
package com.ibm.plugin.rules.detection.pynetdicom;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.rule.version.LibrarySelection;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.plugin.TestBase;
import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.python.api.PythonCheck;
import org.sonar.plugins.python.api.PythonVisitorContext;
import org.sonar.plugins.python.api.symbols.Symbol;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.python.checks.utils.PythonCheckVerifier;

class PynetdicomTest extends TestBase {

    private static final String FIXTURES = "src/test/files/rules/detection/pynetdicom/";
    private final List<INode> connections = new ArrayList<>();
    private final List<String> transports = new ArrayList<>();

    @AfterEach
    void resetSelection() {
        LibrarySelections.reset();
    }

    @Test
    void rejectsUnrelatedOrUnknownReceivers() {
        PythonCheckVerifier.verifyNoIssue(FIXTURES + "PynetdicomUnrelatedTestFile.py", this);
        assertThat(connections).isEmpty();
    }

    @Test
    void skipsMakeServerBeforeItWasAdded() {
        LibrarySelections.set(LibrarySelection.parse("pynetdicom@1.2"));
        PythonCheckVerifier.verify(FIXTURES + "PynetdicomLegacyTestFile.py", this);
        assertThat(transports).containsExactly("-", "TLS");
    }

    @Test
    void onlyAssociationsExistBeforeTlsSupport() {
        LibrarySelections.set(LibrarySelection.parse("pynetdicom@1.1"));
        PythonCheckVerifier.verify(FIXTURES + "PynetdicomBeforeTlsTestFile.py", this);
        assertThat(transports).containsExactly("-", "-");
    }

    @Test
    void followsTheContextAndReceiverInEffectAtEachUse() {
        PythonCheckVerifier.verify(FIXTURES + "PynetdicomReassignmentTestFile.py", this);
        assertThat(transports)
                .containsExactly("TLSv1.2", "TLS", "TLSv1.3", "TLSv1.2", "-", "-", "TLS");
    }

    @Test
    void clientRequiresAContextInTheFirstSlotOfThePair() {
        PythonCheckVerifier.verify(FIXTURES + "PynetdicomAssociateTestFile.py", this);
        assertThat(transports)
                .containsExactly(
                        "TLS", "TLS", "TLS", "-", "-", "-", "-", // keyword, positional, local
                        "TLS", "TLS", // documented example, list
                        "-", "-", "-", "-", "-", // helper, unknown call, conditional, literals
                        "-", "-", "-", "-", // parameter, attribute, helper, malformed pair
                        "TLS", // import aliases and an inline receiver
                        "-", "-", "-"); // wrong slot, missing pair, unknown pair length
    }

    @Test
    void serverRequiresASingleSslContext() {
        PythonCheckVerifier.verify(FIXTURES + "PynetdicomServerTestFile.py", this);
        assertThat(transports)
                .containsExactly(
                        "TLS", "TLS", "TLS", "-", "-", "TLS", "-", "-", // basic forms
                        "TLS", "-", "-", "-",
                        "TLS", // docs, helper, conditional, attribute, server_class
                        "-", "-", "-", "TLS"); // list, unrelated class, tuple, annotated context
    }

    @Test
    void onlyReportsAnExactVersionWhenPinnedAtTheCall() {
        PythonCheckVerifier.verify(FIXTURES + "PynetdicomTlsVersionTestFile.py", this);
        assertThat(transports)
                .containsExactly(
                        // a version is stated
                        "TLSv1.2",
                        "TLSv1.1",
                        "TLSv1.0",
                        "TLSv1.3",
                        "TLSv1.2",
                        "TLSv1.2",
                        "SSLv3",
                        // TLS without a version
                        "TLS",
                        "TLS",
                        "TLS",
                        "TLS",
                        "TLS",
                        "TLS",
                        "TLS",
                        "TLS",
                        "TLS",
                        "TLS", // the new context has no bounds
                        "-", // unrelated constructor
                        "TLS", // shadowed protocol name
                        "TLSv1.2", // imported constant
                        "TLSv1.3", // chained bounds and aliased TLSVersion
                        "TLS", // conditional chained override
                        "TLS", // widened through an alias
                        "SSLv3",
                        "TLS", // same pair before and after configuring its context
                        "TLSv1.2",
                        "TLSv1.2", // local bound to a qualified protocol constant
                        "TLS", // unrelated TLSVersion enum
                        "TLSv1.3", // conditional setting unrelated to either bound
                        "TLS",
                        "TLS", // literal lookalikes
                        "TLS",
                        "TLS"); // open bound and nonexistent protocol constant
    }

    @Test
    void cbomRetainsBothTlsReferencesWhenMergingDicomOccurrences() {
        PythonCheckVerifier.verify(FIXTURES + "PynetdicomMixedTestFile.py", this);
        assertThat(transports).containsExactly("-", "TLSv1.2", "TLSv1.2", "TLSv1.3");
        CBOMOutputFile output = new CBOMOutputFile();
        connections.forEach(node -> output.add(List.of(node)));
        var components =
                output.getBom().getComponents().stream()
                        .collect(Collectors.toMap(Component::getName, component -> component));
        assertThat(components).containsOnlyKeys("DICOM", "TLSv1.2", "TLSv1.3");
        Component dicom = components.get("DICOM");
        assertThat(dicom.getEvidence().getOccurrences()).hasSize(4);
        assertThat(dicom.getCryptoProperties().getProtocolProperties().getCryptoRefArray())
                .containsExactlyInAnyOrder(
                        components.get("TLSv1.2").getBomRef(),
                        components.get("TLSv1.3").getBomRef());
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<PythonCheck, Tree, Symbol, PythonVisitorContext> detectionStore,
            @Nonnull List<INode> nodes) {
        assertThat(detectionStore.getDetectionValueContext()).isInstanceOf(ProtocolContext.class);
        assertThat(detectionStore.getDetectionValues())
                .singleElement()
                .isInstanceOf(ValueAction.class);
        assertThat(nodes).hasSize(1);
        INode protocolNode = nodes.getFirst();
        connections.add(protocolNode);
        assertThat(protocolNode).isInstanceOf(Protocol.class);
        assertThat(protocolNode.asString()).isEqualTo("DICOM");
        assertThat(protocolNode.getLibrary()).contains("pynetdicom");
        var contexts =
                detectionStore.getChildren().stream()
                        .filter(child -> child.getActionValue().isPresent())
                        .toList();
        if (protocolNode.getChildren().isEmpty()) {
            assertThat(contexts).as("finding %d", findingId).isEmpty();
            transports.add("-");
            return;
        }
        assertThat(contexts)
                .singleElement()
                .satisfies(child -> {
                    assertThat(child.getActionValue().orElseThrow().asString()).isEqualTo("TLS");
                    assertThat(child.getChildrenForMethod()).hasSize(2);
                });
        assertThat(protocolNode.getChildren()).as("finding %d", findingId).hasSize(1);
        INode transport = protocolNode.getChildren().values().iterator().next();
        assertThat(transport.getLibrary()).contains("python");
        String name = transport.asString();
        transports.add(name);
        if (name.startsWith("SSL")) {
            assertThat(transport).isExactlyInstanceOf(Protocol.class);
            assertThat(transport.getChildren()).isEmpty();
        } else {
            assertThat(transport).isInstanceOf(TLS.class);
            INode version = transport.getChildren().get(Version.class);
            if ("TLS".equals(name)) {
                assertThat(version).isNull();
            } else {
                assertThat(version.asString()).isEqualTo(name.substring("TLSv".length()));
            }
        }
    }
}
