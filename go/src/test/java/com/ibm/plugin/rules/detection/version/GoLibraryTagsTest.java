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
import com.ibm.engine.rule.version.RuleSetVersions;
import com.ibm.plugin.rules.detection.GoDetectionRules;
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
 * Every rule set names the module its rules are for, so a selection that does not list a module
 * skips all of its rules. Rules for the standard library name the platform {@code go} and run under
 * any selection that does not name it.
 *
 * <p>A Go rule names a package by its import path, e.g. {@code crypto/aes} or {@code
 * golang.org/x/crypto/sha3}; as in Go, a path whose first element has a dot is in a module, any
 * other is in the standard library. A receiver type written {@code pkg.Type} does not say which, so
 * a rule set must also name an import path.
 */
class GoLibraryTagsTest {

    private static final Map<String, String> LIBRARY_BY_MODULE =
            Map.of("golang.org/x/crypto", "golang.org/x/crypto");

    private static final String STANDARD_LIBRARY = "go";

    @Test
    void everyRuleSetNamesTheModuleOfItsPackages() {
        final Map<Class<?>, Set<String>> librariesByRuleSet = new LinkedHashMap<>();
        final Map<Class<?>, Boolean> namesAPath = new LinkedHashMap<>();
        final Set<String> unknown = new TreeSet<>();
        for (IDetectionRule<?> rule : reachableRules()) {
            final Class<?> ruleSet = RuleSets.declaringRuleSet(rule).orElseThrow();
            final Set<String> libraries =
                    librariesByRuleSet.computeIfAbsent(ruleSet, k -> new TreeSet<>());
            namesAPath.putIfAbsent(ruleSet, false);
            for (String path : importPaths(rule)) {
                namesAPath.put(ruleSet, true);
                if (isStandardLibrary(path)) {
                    continue;
                }
                final Optional<String> library = libraryOf(path);
                if (library.isPresent()) {
                    libraries.add(library.get());
                } else {
                    unknown.add(path);
                }
            }
        }
        assertThat(unknown).as("packages of a module with no library id; add the module").isEmpty();

        final Map<String, String> problems = new TreeMap<>();
        librariesByRuleSet.forEach((ruleSet, libraries) -> {
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            final String expected =
                    libraries.isEmpty() ? STANDARD_LIBRARY : libraries.iterator().next();
            if (!namesAPath.get(ruleSet)) {
                problems.put(name(ruleSet), "names no import path to tell its module from");
            } else if (libraries.size() > 1) {
                problems.put(name(ruleSet), "mixes " + libraries + "; split it per module");
            } else if (!Objects.equals(expected, versions.library())
                    || versions.platform() != libraries.isEmpty()) {
                problems.put(
                        name(ruleSet),
                        "names "
                                + (versions.library() == null
                                        ? "no library"
                                        : (versions.platform() ? "platform " : "library ")
                                                + versions.library())
                                + " but matches "
                                + (libraries.isEmpty() ? "the standard library" : libraries));
            }
        });
        assertThat(problems).as("rule sets with the wrong @LibraryVersions library").isEmpty();
    }

    private static boolean isStandardLibrary(@Nonnull String path) {
        return !path.substring(0, path.indexOf('/')).contains(".");
    }

    @Nonnull
    private static Optional<String> libraryOf(@Nonnull String path) {
        return LIBRARY_BY_MODULE.entrySet().stream()
                .filter(entry ->
                        path.equals(entry.getKey()) || path.startsWith(entry.getKey() + "/"))
                .map(Map.Entry::getValue)
                .findFirst();
    }

    /** The import paths a rule's receivers and parameters name, without their type. */
    @Nonnull
    private static List<String> importPaths(@Nonnull IDetectionRule<?> rule) {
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
                .map(type -> type.replaceFirst("^[*\\[\\]]+", ""))
                .filter(type -> type.contains("/"))
                .map(type ->
                        type.lastIndexOf('.') > type.lastIndexOf('/')
                                ? type.substring(0, type.lastIndexOf('.'))
                                : type)
                .toList();
    }

    @Nonnull
    private static List<IDetectionRule<?>> reachableRules() {
        final Set<IDetectionRule<?>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        final Deque<IDetectionRule<?>> pending =
                new ArrayDeque<>(RuleSets.rulesOf(GoDetectionRules.class));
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
