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
package com.ibm.plugin.rules.detection.nimbus;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.mapper.model.ContextualEvidence;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.Signature;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.output.cyclondx.CBOMOptions;
import com.ibm.output.cyclondx.CBOMOutputFileFactory;
import com.ibm.plugin.TestBase;
import com.ibm.plugin.TestJars;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class NimbusSignatureTest extends TestBase {
    private final List<INode> findings = new ArrayList<>();
    private final List<String> providers = new ArrayList<>();

    @Test
    void detectsInlineAndLocalProvidersOnce() {
        scan("NimbusSignatureTestFile.java");
        assertThat(providers)
                .containsExactly(
                        "ECDSASigner", "ECDSAVerifier", "Ed25519Signer", "Ed25519Verifier");
    }

    @Test
    void coversOverloadsAndKeepsOneCbomOccurrenceForAReusedSigner() {
        scan("NimbusSignatureVariants.java");
        assertThat(providers).hasSize(10);
        var bom =
                new CBOMOutputFileFactory(CBOMOptions.DEFAULT)
                        .createOutputFormat(findings)
                        .getBom();
        assertThat(bom.getComponents())
                .filteredOn(component -> component.getName().equals("ECDSA-secp256r1-SHA-256"))
                .singleElement()
                .satisfies(component ->
                        assertThat(component.getEvidence().getOccurrences())
                                .extracting(Occurrence::getLine)
                                .containsExactly(31));
    }

    @Test
    void resolvesTheHeaderAndSignerOfEachTokenIndependently() {
        scan("NimbusJwsHeaders.java");
        assertThat(providers).hasSize(9);
    }

    @ParameterizedTest
    @EnumSource(
            value = Version.class,
            names = {"VERSION_16", "VERSION_17"})
    void reportsSignaturesAndRetainsJwtVerification(Version version) throws Exception {
        scan("NimbusSignatureTestFile.java");
        assertThat(findings.stream().filter(ContextualEvidence.class::isInstance))
                .extracting(INode::asString)
                .containsExactly("JWT", "JWT");

        var options = CBOMOptions.builder().specVersion(version).build();
        var bom = new CBOMOutputFileFactory(options).createOutputFormat(findings).getBom();
        var components =
                bom.getComponents().stream()
                        .collect(Collectors.toMap(Component::getName, Function.identity()));
        assertThat(components)
                .containsOnlyKeys(
                        "ECDSA-secp256r1-SHA-256", "SHA-256", "ECDSA", "Ed25519", "SHA-512");
        var signed = components.get("ECDSA-secp256r1-SHA-256");
        assertThat(signed.getCryptoProperties().getAlgorithmProperties().getCurve())
                .isEqualTo("secp256r1");
        assertThat(signed.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions())
                .containsExactly(CryptoFunction.SIGN);
        assertThat(signed.getEvidence().getOccurrences())
                .extracting(Occurrence::getLine)
                .containsExactly(20);
        var ec = components.get("ECDSA");
        assertThat(ec.getCryptoProperties().getAlgorithmProperties().getCurve()).isNull();
        assertThat(ec.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions())
                .containsExactly(CryptoFunction.VERIFY);
        assertThat(ec.getEvidence().getOccurrences())
                .extracting(Occurrence::getLine)
                .containsExactly(21);
        var ed = components.get("Ed25519");
        assertThat(ed.getCryptoProperties().getAlgorithmProperties().getCurve())
                .isEqualTo("Edwards25519");
        assertThat(ed.getCryptoProperties().getAlgorithmProperties().getCryptoFunctions())
                .containsExactlyInAnyOrder(CryptoFunction.SIGN, CryptoFunction.VERIFY);
        assertThat(ed.getEvidence().getOccurrences())
                .extracting(Occurrence::getLine)
                .containsExactlyInAnyOrder(26, 27);
        String json = BomGeneratorFactory.createJson(version, bom).toJsonString();
        assertThat(new JsonParser().validate(json, version)).isEmpty();
    }

    private void scan(String file) {
        CheckVerifier.newVerifier()
                .onFile("src/test/files/rules/detection/nimbus/" + file)
                .withChecks(this)
                .withClassPath(List.of(TestJars.jar("nimbus-jose-jwt-9.40.jar")))
                .verifyIssues();
    }

    @Override
    public void asserts(
            int findingId,
            @Nonnull DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> detectionStore,
            @Nonnull List<INode> nodes) {
        findings.addAll(nodes);
        if (detectionStore.getDetectionValueContext() instanceof SignatureContext) {
            var provider = detectionStore.getActionValue().orElseThrow();
            assertThat(provider).isInstanceOf(ValueAction.class);
            if (provider.asString().equals("JWS")) {
                var signers =
                        detectionStore.getChildrenForMethod().stream()
                                .flatMap(sign -> sign.getChildren().stream())
                                .flatMap(signer -> signer.getActionValue().stream())
                                .toList();
                if (signers.isEmpty()) {
                    assertThat(nodes).isEmpty();
                    return;
                }
                assertThat(signers).hasSize(1);
                provider = signers.getFirst();
                assertThat(provider.asString()).isEqualTo("ECDSASigner");
            } else {
                assertThat(provider.asString()).isNotEqualTo("ECDSASigner");
            }
            providers.add(provider.asString());
            assertThat(nodes).hasSize(1);
            var signature = nodes.getFirst();
            assertThat(signature.getKind()).isEqualTo(Signature.class);
            assertThat(signature.getChildren()).doesNotContainKey(Signature.class);
            if (signature.asString().equals("ECDSA")) {
                assertThat(signature.getChildren())
                        .doesNotContainKeys(EllipticCurve.class, MessageDigest.class);
            }
            boolean signer = provider.asString().endsWith("Signer");
            assertThat(signature.getChildren())
                    .containsKey(signer ? Sign.class : Verify.class)
                    .doesNotContainKey(signer ? Verify.class : Sign.class);
        }
    }
}
