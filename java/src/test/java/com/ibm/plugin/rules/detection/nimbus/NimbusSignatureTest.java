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
import com.ibm.engine.model.SignatureAction;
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
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.tools.ToolProvider;
import org.cyclonedx.Version;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.sonar.java.checks.verifier.CheckVerifier;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Tree;

class NimbusSignatureTest extends TestBase {
    private static final String FIXTURES = "src/test/files/rules/detection/nimbus/";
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
    void reportsSigningAtTheCallWhenTheSignerIsInjected(Version version, @TempDir Path classes)
            throws Exception {
        String factory = FIXTURES + "SignerFactory.java";
        String issuer = FIXTURES + "TokenSigner.java";
        var nimbus = TestJars.jar("nimbus-jose-jwt-9.40.jar");
        // CheckVerifier needs compiled siblings on its classpath to resolve both classes.
        String[] args = {"-classpath", nimbus.getPath(), "-d", classes.toString(), factory, issuer};
        assertThat(ToolProvider.getSystemJavaCompiler().run(null, null, null, args)).isZero();
        CheckVerifier.newVerifier()
                .onFiles(factory, issuer)
                .withChecks(this)
                .withClassPath(List.of(nimbus, classes.toFile()))
                .verifyIssues();
        assertThat(providers).isEmpty();

        var components = validatedComponents(version);
        assertThat(components).containsOnlyKeys("ECDSA-secp256r1-SHA-256", "SHA-256");
        assertEs256Signing(components, "TokenSigner.java", 17);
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

        var components = validatedComponents(version);
        assertThat(components)
                .containsOnlyKeys(
                        "ECDSA-secp256r1-SHA-256", "SHA-256", "ECDSA", "Ed25519", "SHA-512");
        assertEs256Signing(components, "NimbusSignatureTestFile.java", 20);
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
    }

    private Map<String, Component> validatedComponents(Version version) throws Exception {
        var options = CBOMOptions.builder().specVersion(version).build();
        var bom = new CBOMOutputFileFactory(options).createOutputFormat(findings).getBom();
        String json = BomGeneratorFactory.createJson(version, bom).toJsonString();
        assertThat(new JsonParser().validate(json, version)).isEmpty();
        return bom.getComponents().stream()
                .collect(Collectors.toMap(Component::getName, Function.identity()));
    }

    private static void assertEs256Signing(
            Map<String, Component> components, String file, int line) {
        var signature = components.get("ECDSA-secp256r1-SHA-256");
        var algorithm = signature.getCryptoProperties().getAlgorithmProperties();
        assertThat(algorithm.getCurve()).isEqualTo("secp256r1");
        assertThat(algorithm.getCryptoFunctions()).containsExactly(CryptoFunction.SIGN);
        assertThat(signature.getEvidence().getOccurrences())
                .singleElement()
                .satisfies(occurrence -> {
                    assertThat(occurrence.getLocation()).endsWith(file);
                    assertThat(occurrence.getLine()).isEqualTo(line);
                });
    }

    private void scan(String file) {
        CheckVerifier.newVerifier()
                .onFile(FIXTURES + file)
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
            boolean signer;
            if (provider.asString().equals("JWS")) {
                var signers =
                        detectionStore.getChildrenForMethod().stream()
                                .flatMap(sign -> sign.getChildren().stream())
                                .flatMap(child -> child.getActionValue().stream())
                                .toList();
                if (nodes.isEmpty()) {
                    assertThat(signers).isEmpty();
                    return;
                }
                assertThat(
                                detectionStore.getChildrenForMethod().stream()
                                        .flatMap(call -> call.getActionValue().stream()))
                        .singleElement()
                        .isInstanceOfSatisfying(
                                SignatureAction.class,
                                action ->
                                        assertThat(action.getAction())
                                                .isEqualTo(SignatureAction.Action.SIGN));
                if (!signers.isEmpty()) {
                    assertThat(signers).hasSize(1);
                    assertThat(signers.getFirst().asString()).isEqualTo("ECDSASigner");
                    providers.add(signers.getFirst().asString());
                }
                signer = true;
            } else {
                assertThat(provider.asString()).isNotEqualTo("ECDSASigner");
                providers.add(provider.asString());
                signer = provider.asString().endsWith("Signer");
            }
            assertThat(nodes).hasSize(1);
            var signature = nodes.getFirst();
            assertThat(signature.getKind()).isEqualTo(Signature.class);
            assertThat(signature.getChildren()).doesNotContainKey(Signature.class);
            if (signature.asString().equals("ECDSA")) {
                assertThat(signature.getChildren())
                        .doesNotContainKeys(EllipticCurve.class, MessageDigest.class);
            }
            assertThat(signature.getChildren())
                    .containsKey(signer ? Sign.class : Verify.class)
                    .doesNotContainKey(signer ? Verify.class : Sign.class);
        }
    }
}
