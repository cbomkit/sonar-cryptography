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
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.Parameter;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.RuleSetVersions;
import com.ibm.plugin.rules.detection.CSharpDetectionRules;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

/**
 * Every rule set names the library its rules are for, so a selection that does not list a library
 * skips all of its rules. The .NET base class library and Schannel, which ship with .NET and
 * Windows, are platform rules: they name {@code dotnet} and {@code windows}, and run under any
 * selection that does not name them. The rules for types only .NET Framework has name {@code
 * dotnet-framework}; {@code DotNetPlatformRangeTest} decides which those are, by the types.
 *
 * <p>Most C# rules match any receiver, since the frontend has no type information, so the types a
 * rule names cannot tell which library it is for. A rule set's library follows from the package it
 * lives in instead, one package per library. A set that only combines nested sets, and declares no
 * rule of its own, may name none.
 */
class CSharpLibraryTagsTest {

    private static final String RULES = "com.ibm.plugin.rules.detection.";

    private static final Map<String, String> LIBRARY_BY_PACKAGE = new HashMap<>();

    static {
        LIBRARY_BY_PACKAGE.put("fodicom", "fo-dicom");
        LIBRARY_BY_PACKAGE.put("mailkit", "mailkit");
        LIBRARY_BY_PACKAGE.put("npgsql", "npgsql");
        LIBRARY_BY_PACKAGE.put("openssl", "openssl");
    }

    private static final Map<String, Set<String>> PLATFORMS_BY_PACKAGE =
            Map.of("dotnet", Set.of("dotnet", "dotnet-framework"), "schannel", Set.of("windows"));

    @Test
    void everyRuleSetNamesTheLibraryOfItsPackage() {
        final Map<String, String> problems = new TreeMap<>();
        final Set<Class<?>> declaring = declaringRuleSets();
        for (Class<?> ruleSet : ruleSets()) {
            final String name = ruleSet.getName();
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            final String declared = versions.library();
            if (!name.startsWith(RULES) || name.indexOf('.', RULES.length()) < 0) {
                if (declared != null) {
                    problems.put(name, "is a registry of every library but names " + declared);
                }
                continue;
            }
            if (declared == null && !declaring.contains(ruleSet)) {
                // only combines nested sets, which name their own
                continue;
            }
            final String rulesPackage =
                    name.substring(RULES.length(), name.indexOf('.', RULES.length()));
            if (PLATFORMS_BY_PACKAGE.containsKey(rulesPackage)) {
                final Set<String> platforms = PLATFORMS_BY_PACKAGE.get(rulesPackage);
                if (!platforms.contains(declared) || !versions.platform()) {
                    problems.put(
                            name,
                            "is a rule set of platform "
                                    + String.join(" or ", new TreeSet<>(platforms))
                                    + " but names "
                                    + (declared == null ? "no library" : declared)
                                    + (versions.platform() ? "" : " as a library"));
                }
            } else if (versions.platform()) {
                problems.put(name, "is a library's rule set but is marked as a platform");
            } else if (!LIBRARY_BY_PACKAGE.containsKey(rulesPackage)) {
                problems.put(name, "is in " + rulesPackage + ", which names no library; add it");
            } else if (!Objects.equals(LIBRARY_BY_PACKAGE.get(rulesPackage), declared)) {
                problems.put(
                        name,
                        "names "
                                + (declared == null ? "no library" : declared)
                                + " but its package is for "
                                + LIBRARY_BY_PACKAGE.get(rulesPackage));
            }
        }
        assertThat(problems).as("rule sets with the wrong @LibraryVersions library").isEmpty();
    }

    /** The rule sets that declare a reachable rule. */
    @Nonnull
    private static Set<Class<?>> declaringRuleSets() {
        final Set<Class<?>> declaring = new LinkedHashSet<>();
        final Set<IDetectionRule<?>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        final Deque<IDetectionRule<?>> pending =
                new ArrayDeque<>(RuleSets.rulesOf(CSharpDetectionRules.class));
        while (!pending.isEmpty()) {
            final IDetectionRule<?> rule = pending.pop();
            if (!seen.add(rule)) {
                continue;
            }
            RuleSets.declaringRuleSet(rule).ifPresent(declaring::add);
            pending.addAll(rule.nextDetectionRules());
            if (rule instanceof DetectionRule<?> detectionRule) {
                for (Parameter<?> parameter : detectionRule.parameters()) {
                    pending.addAll(parameter.getDetectionRules());
                }
            }
        }
        return declaring;
    }

    /** The rule sets reachable from the registry, and the ones nested in them. */
    @Nonnull
    private static Set<Class<?>> ruleSets() {
        final Set<Class<?>> ruleSets = new LinkedHashSet<>();
        ruleSets.add(CSharpDetectionRules.class);
        final Set<IDetectionRule<?>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        final Deque<IDetectionRule<?>> pending =
                new ArrayDeque<>(RuleSets.rulesOf(CSharpDetectionRules.class));
        while (!pending.isEmpty()) {
            final IDetectionRule<?> rule = pending.pop();
            if (!seen.add(rule)) {
                continue;
            }
            RuleSets.declaringRuleSet(rule).ifPresent(ruleSets::add);
            pending.addAll(rule.nextDetectionRules());
            if (rule instanceof DetectionRule<?> detectionRule) {
                for (Parameter<?> parameter : detectionRule.parameters()) {
                    pending.addAll(parameter.getDetectionRules());
                }
            }
        }
        final Deque<Class<?>> outer = new ArrayDeque<>(ruleSets);
        while (!outer.isEmpty()) {
            final Class<?> type = outer.pop();
            for (Class<?> nested : type.getDeclaredClasses()) {
                if (DetectionRuleSet.class.isAssignableFrom(nested) && ruleSets.add(nested)) {
                    outer.add(nested);
                }
            }
            if (type.getEnclosingClass() != null
                    && DetectionRuleSet.class.isAssignableFrom(type.getEnclosingClass())
                    && ruleSets.add(type.getEnclosingClass())) {
                outer.add(type.getEnclosingClass());
            }
        }
        return ruleSets;
    }
}
