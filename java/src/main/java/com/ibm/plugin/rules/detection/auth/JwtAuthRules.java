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
package com.ibm.plugin.rules.detection.auth;

import com.ibm.engine.model.context.AuthContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

@SuppressWarnings("java:S1192")
public final class JwtAuthRules extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> JJWT_PARSE_SIGNED =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("io.jsonwebtoken.JwtParser")
                    .forMethods("parseSignedClaims", "parseClaimsJws")
                    .shouldBeDetectedAs(new ValueActionFactory<>("JWT"))
                    .withAnyParameters()
                    .buildForContext(new AuthContext(AuthContext.Kind.JWT))
                    .inBundle(() -> "Auth")
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> NIMBUS_SIGNED_JWT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("com.nimbusds.jwt.SignedJWT", "com.nimbusds.jose.JWSObject")
                    .forMethods("verify")
                    .shouldBeDetectedAs(new ValueActionFactory<>("JWT"))
                    .withAnyParameters()
                    .buildForContext(new AuthContext(AuthContext.Kind.JWT))
                    .inBundle(() -> "Auth")
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> AUTH0_JWT_VERIFIER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("com.auth0.jwt.interfaces.JWTVerifier")
                    .forMethods("verify")
                    .shouldBeDetectedAs(new ValueActionFactory<>("JWT"))
                    .withAnyParameters()
                    .buildForContext(new AuthContext(AuthContext.Kind.JWT))
                    .inBundle(() -> "Auth")
                    .withoutDependingDetectionRules();

    @LibraryVersions(library = "jjwt", note = "every release")
    static final class Jjwt extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(JJWT_PARSE_SIGNED);
        }
    }

    @LibraryVersions(library = "nimbus-jose-jwt", note = "every release")
    static final class NimbusJoseJwt extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(NIMBUS_SIGNED_JWT);
        }
    }

    @LibraryVersions(library = "java-jwt", note = "every release")
    static final class JavaJwt extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(AUTH0_JWT_VERIFIER);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(Jjwt.class, NimbusJoseJwt.class, JavaJwt.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
