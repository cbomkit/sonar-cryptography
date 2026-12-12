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
public final class SamlAuthRules extends DetectionRuleSet<Tree> {

    private static final IDetectionRule<Tree> OPENSAML_SIGNATURE_VALIDATOR =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.opensaml.xmlsec.signature.support.SignatureValidator")
                    .forMethods("validate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("SAML"))
                    .withAnyParameters()
                    .buildForContext(new AuthContext(AuthContext.Kind.SAML))
                    .inBundle(() -> "Auth")
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> OPENSAML_PROFILE_VALIDATOR =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("org.opensaml.saml.security.impl.SAMLSignatureProfileValidator")
                    .forMethods("validate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("SAML"))
                    .withAnyParameters()
                    .buildForContext(new AuthContext(AuthContext.Kind.SAML))
                    .inBundle(() -> "Auth")
                    .withoutDependingDetectionRules();

    private static final IDetectionRule<Tree> SPRING_SAML2_PROVIDER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes(
                            "org.springframework.security.saml2.provider.service.authentication.OpenSaml4AuthenticationProvider")
                    .forMethods("authenticate")
                    .shouldBeDetectedAs(new ValueActionFactory<>("SAML"))
                    .withAnyParameters()
                    .buildForContext(new AuthContext(AuthContext.Kind.SAML))
                    .inBundle(() -> "Auth")
                    .withoutDependingDetectionRules();

    @LibraryVersions(library = "opensaml", note = "every release")
    static final class OpenSaml extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(OPENSAML_SIGNATURE_VALIDATOR, OPENSAML_PROFILE_VALIDATOR);
        }
    }

    @LibraryVersions(library = "spring-security", note = "every release")
    static final class SpringSecurity extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(SPRING_SAML2_PROVIDER);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(OpenSaml.class, SpringSecurity.class)
                .flatMap(set -> RuleSets.rulesOf(set).stream())
                .toList();
    }
}
