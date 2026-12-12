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
package com.ibm.plugin.rules.detection.version;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.Parameter;
import com.ibm.engine.rule.RuleSets;
import com.ibm.plugin.rules.detection.JavaDetectionRules;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

/**
 * Every rule set names the library its rules are for, so a selection that does not list a library
 * skips all of its rules. Platform rules, for the JDK and for the Servlet and JAX-RS APIs an
 * application server provides, name none and always run.
 */
class JavaLibraryTagsTest {

    private static final Map<String, String> LIBRARY_BY_PACKAGE = new LinkedHashMap<>();

    static {
        LIBRARY_BY_PACKAGE.put("org.bouncycastle.", "bcprov");
        LIBRARY_BY_PACKAGE.put("org.dcm4che3.", "dcm4che");
        LIBRARY_BY_PACKAGE.put("org.springframework.security.", "spring-security");
        LIBRARY_BY_PACKAGE.put("org.pac4j.", "pac4j");
        LIBRARY_BY_PACKAGE.put("com.auth0.jwt.", "java-jwt");
        LIBRARY_BY_PACKAGE.put("io.jsonwebtoken.", "jjwt");
        LIBRARY_BY_PACKAGE.put("com.nimbusds.jose.", "nimbus-jose-jwt");
        LIBRARY_BY_PACKAGE.put("com.nimbusds.jwt.", "nimbus-jose-jwt");
        LIBRARY_BY_PACKAGE.put("com.nimbusds.openid.connect.sdk.", "oauth2-oidc-sdk");
        LIBRARY_BY_PACKAGE.put("org.opensaml.", "opensaml");
    }

    private static final List<String> PLATFORM_PACKAGES =
            List.of(
                    "java.",
                    "javax.crypto.",
                    "javax.net.ssl.",
                    "javax.servlet.",
                    "jakarta.servlet.",
                    "javax.ws.rs.",
                    "jakarta.ws.rs.");

    @Test
    void everyRuleSetNamesTheLibraryOfItsTypes() {
        final Map<Class<?>, Set<String>> librariesByRuleSet = new LinkedHashMap<>();
        final Set<String> unknown = new TreeSet<>();
        for (IDetectionRule<?> rule : reachableRules()) {
            final Class<?> ruleSet = RuleSets.declaringRuleSet(rule).orElseThrow();
            final Set<String> libraries =
                    librariesByRuleSet.computeIfAbsent(ruleSet, k -> new TreeSet<>());
            for (String type : types(rule)) {
                final Optional<String> library = libraryOf(type);
                if (library.isPresent()) {
                    libraries.add(library.get());
                } else if (PLATFORM_PACKAGES.stream().noneMatch(type::startsWith)) {
                    unknown.add(type);
                }
            }
        }
        assertThat(unknown)
                .as("types of neither a platform package nor a known library; add their package")
                .isEmpty();

        final Map<String, String> problems = new TreeMap<>();
        librariesByRuleSet.forEach((ruleSet, libraries) -> {
            final String declared = RuleSets.versionsOf(ruleSet).library();
            if (libraries.size() > 1) {
                problems.put(name(ruleSet), "mixes " + libraries + "; split it per library");
            } else if (!Objects.equals(libraries.stream().findFirst().orElse(null), declared)) {
                problems.put(
                        name(ruleSet),
                        "names "
                                + (declared == null ? "no library" : declared)
                                + " but matches "
                                + (libraries.isEmpty() ? "platform types" : libraries));
            }
        });
        assertThat(problems).as("rule sets with the wrong @LibraryVersions library").isEmpty();
    }

    @Nonnull
    private static Optional<String> libraryOf(@Nonnull String type) {
        return LIBRARY_BY_PACKAGE.entrySet().stream()
                .filter(entry -> type.startsWith(entry.getKey()))
                .map(Map.Entry::getValue)
                .findFirst();
    }

    /** The types a rule is invoked on and takes as parameters, without primitives and arrays. */
    @Nonnull
    private static List<String> types(@Nonnull IDetectionRule<?> rule) {
        final List<String> owners;
        final List<String> parameters = new ArrayList<>();
        if (rule instanceof DetectionRule<?> detectionRule) {
            owners = detectionRule.matchers().getInvokedObjectTypeStringsSerializable();
            detectionRule.parameters().stream()
                    .map(Parameter::getParameterType)
                    .forEach(parameters::add);
        } else if (rule instanceof MethodDetectionRule<?> methodDetectionRule) {
            owners = methodDetectionRule.matchers().getInvokedObjectTypeStringsSerializable();
        } else {
            owners = List.of();
        }
        return Stream.concat(owners.stream(), parameters.stream())
                .map(type -> type.replace("[]", ""))
                .filter(type -> type.contains("."))
                .toList();
    }

    @Nonnull
    private static List<IDetectionRule<?>> reachableRules() {
        final Set<IDetectionRule<?>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        final Deque<IDetectionRule<?>> pending =
                new ArrayDeque<>(RuleSets.rulesOf(JavaDetectionRules.class));
        final List<IDetectionRule<?>> rules = new ArrayList<>();
        while (!pending.isEmpty()) {
            final IDetectionRule<?> rule = pending.pop();
            if (!seen.add(rule)) {
                continue;
            }
            rules.add(rule);
            pending.addAll(rule.nextDetectionRules());
            if (rule instanceof DetectionRule<?> detectionRule) {
                for (Parameter<?> parameter : detectionRule.parameters()) {
                    pending.addAll(parameter.getDetectionRules());
                }
            }
        }
        return rules;
    }

    @Nonnull
    private static String name(@Nonnull Class<?> ruleSet) {
        final Class<?> outer = ruleSet.getEnclosingClass();
        return outer == null
                ? ruleSet.getSimpleName()
                : outer.getSimpleName() + "." + ruleSet.getSimpleName();
    }
}
