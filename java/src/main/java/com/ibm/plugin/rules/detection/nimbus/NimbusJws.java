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

import com.ibm.engine.language.java.JavaArgumentTrace;
import com.ibm.engine.model.context.SignatureContext;
import com.ibm.engine.model.factory.AlgorithmFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

/** A token's header selects the algorithm for the signer passed to its sign method. */
@LibraryVersions(library = "nimbus-jose-jwt")
public final class NimbusJws extends DetectionRuleSet<Tree> {
    private static final String JOSE = "com.nimbusds.jose.";
    private static final String JWS = JOSE + "JWSObject";
    private static final String JWT = "com.nimbusds.jwt.SignedJWT";
    private static final String BUILDER = JOSE + "JWSHeader$Builder";
    private static final String ALGORITHM = JOSE + "JWSAlgorithm";

    private static final IDetectionRule<Tree> HEADER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(JOSE + "JWSHeader", BUILDER)
                    .forConstructor()
                    .withMethodParameter(ALGORITHM)
                    .shouldBeDetectedAs(new AlgorithmFactory<>())
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SIGN =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(JWS, JWT)
                    .forMethods("sign")
                    .withMethodParameter(JOSE + "JWSSigner")
                    .addDependingDetectionRules(
                            List.of(NimbusSignatureProvider.provider("ECDSASigner")))
                    .buildForContext(new SignatureContext())
                    .withoutDependingDetectionRules();

    @Nonnull
    private static IDetectionRule<Tree> token(@Nonnull String type, @Nonnull String payload) {
        return new DetectionRuleBuilder<Tree>()
                .createDetectionRule()
                .forObjectExactTypes(type)
                .forConstructor()
                .shouldBeDetectedAs(new ValueActionFactory<>("JWS"))
                .withMethodParameter(JOSE + "JWSHeader")
                .addDependingDetectionRules(
                        List.of(HEADER),
                        JavaArgumentTrace.builder(
                                BUILDER,
                                "build",
                                "type",
                                "contentType",
                                "criticalParams",
                                "jwkURL",
                                "jwk",
                                "x509CertURL",
                                "x509CertThumbprint",
                                "x509CertSHA256Thumbprint",
                                "x509CertChain",
                                "keyID",
                                "base64URLEncodePayload"))
                .withMethodParameter(payload)
                .buildForContext(new SignatureContext())
                .withDependingDetectionRules(List.of(SIGN));
    }

    @Override
    @Nonnull
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(token(JWS, JOSE + "Payload"), token(JWT, "com.nimbusds.jwt.JWTClaimsSet"));
    }
}
