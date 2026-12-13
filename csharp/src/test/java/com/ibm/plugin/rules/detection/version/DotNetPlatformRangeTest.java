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

import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.Parameter;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.RuleSetVersions;
import com.ibm.engine.rule.version.Version;
import com.ibm.plugin.rules.detection.CSharpDetectionRules;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/**
 * Checks the {@code dotnet} rule sets' ranges against the public types each .NET release ships,
 * read from its reference pack, and that {@code dotnet-framework} holds the types only .NET
 * Framework has.
 *
 * <p>C# rules name a type by its simple name, since the frontend has no namespaces, and most match
 * any receiver; only the types they name decide. A rule applies to the releases that ship every
 * type it names, and a rule reached only through others also only where one of those applies. A
 * {@code dotnet} set's range must hold exactly the releases its rules apply to, as {@code
 * BouncyCastleVersionRangeTest} requires for {@code bcprov}.
 *
 * <p>A set may instead stay unbounded if its types also ship as a NuGet package for earlier
 * releases, as {@link #OUT_OF_BAND} lists, since the API is then usable there too.
 */
class DotNetPlatformRangeTest {

    private static final String PLATFORM = "dotnet";
    private static final String FRAMEWORK = "dotnet-framework";

    /** The first release of each major version, by the reference pack pinned for it. */
    private static final Map<Version, String> PACKS = new LinkedHashMap<>();

    static {
        for (String major : List.of("6", "7", "8", "9", "10", "11")) {
            PACKS.put(Version.of(major), "microsoft.netcore.app.ref." + major + ".0.0.nupkg");
        }
    }

    private static final String FRAMEWORK_PACK =
            "microsoft.netframework.referenceassemblies.net481.1.0.3.nupkg";

    /**
     * Types that also ship in a NuGet package for releases before the one that added them in-box,
     * so a set naming them stays unbounded: Microsoft.Bcl.Cryptography (ML-KEM, ML-DSA, SLH-DSA,
     * X25519, SP 800-108) and System.Security.Cryptography.Cose, .Pkcs, .Xml and .ProtectedData.
     */
    private static final Set<String> OUT_OF_BAND =
            Set.of(
                    "MLKem",
                    "MLKemCng",
                    "MLKemOpenSsl",
                    "MLDsa",
                    "MLDsaCng",
                    "MLDsaOpenSsl",
                    "CompositeMLDsa",
                    "CompositeMLDsaCng",
                    "SlhDsa",
                    "SlhDsaCng",
                    "SlhDsaOpenSsl",
                    "X25519DiffieHellman",
                    "X25519DiffieHellmanCng",
                    "X25519DiffieHellmanOpenSsl",
                    "CoseSigner",
                    "Rfc3161TimestampRequest",
                    "EncryptionMethod",
                    "ProtectedData",
                    "DpapiDataProtector");

    private static final Map<Version, Set<String>> TYPES_BY_RELEASE = new LinkedHashMap<>();
    private static final Set<String> FRAMEWORK_TYPES = new TreeSet<>();

    private static final Map<Class<?>, List<IDetectionRule<?>>> RULES_BY_RULE_SET =
            new LinkedHashMap<>();
    private static final Map<IDetectionRule<?>, Set<Version>> OWN_RELEASES =
            new IdentityHashMap<>();
    private static final Map<IDetectionRule<?>, Set<Version>> REACHED_RELEASES =
            new IdentityHashMap<>();

    @BeforeAll
    static void loadReleasesAndRules() {
        PACKS.forEach((release, pack) ->
                TYPES_BY_RELEASE.put(
                        release, simpleNames(DotNetReferencePacks.types(pack, "ref/"))));
        FRAMEWORK_TYPES.addAll(
                simpleNames(
                        DotNetReferencePacks.types(FRAMEWORK_PACK, "build/.NETFramework/v4.8.1/")));

        final List<IDetectionRule<?>> roots =
                new ArrayList<>(RuleSets.rulesOf(CSharpDetectionRules.class));
        for (IDetectionRule<?> rule : reachableRules(roots)) {
            final Class<?> ruleSet = RuleSets.declaringRuleSet(rule).orElseThrow();
            final String library = RuleSets.versionsOf(ruleSet).library();
            if (PLATFORM.equals(library) || FRAMEWORK.equals(library)) {
                RULES_BY_RULE_SET.computeIfAbsent(ruleSet, k -> new ArrayList<>()).add(rule);
                OWN_RELEASES.put(rule, ownReleases(rule));
            }
        }
        propagateReachedReleases(roots);
    }

    @Test
    void readsTheReferencePacks() {
        // the reader would otherwise pass every check by finding nothing
        assertThat(TYPES_BY_RELEASE.get(Version.of("6"))).contains("Aes", "HKDF", "SHA256");
        assertThat(TYPES_BY_RELEASE.get(Version.of("8"))).contains("SHA3_256", "Shake128");
        assertThat(TYPES_BY_RELEASE.get(Version.of("7"))).doesNotContain("SHA3_256");
        assertThat(TYPES_BY_RELEASE.get(Version.of("11"))).contains("X25519DiffieHellman");
        assertThat(FRAMEWORK_TYPES).contains("RIPEMD160", "MACTripleDES", "ProtectedMemory");
    }

    @Test
    void everyNamedTypeShipsInDotNetOrDotNetFramework() {
        final Set<String> every = new TreeSet<>(FRAMEWORK_TYPES);
        TYPES_BY_RELEASE.values().forEach(every::addAll);
        final Map<String, Set<String>> unknown = new TreeMap<>();
        RULES_BY_RULE_SET.forEach((ruleSet, rules) -> {
            for (IDetectionRule<?> rule : rules) {
                for (String type : types(rule)) {
                    if (!every.contains(type) && !OUT_OF_BAND.contains(type)) {
                        unknown.computeIfAbsent(name(ruleSet), k -> new TreeSet<>()).add(type);
                    }
                }
            }
        });
        assertThat(unknown).as("types no reference pack ships").isEmpty();
    }

    @Test
    void dotnetRuleSetsMatchExactlyTheReleasesInTheirRange() {
        final Map<String, List<String>> problems = new TreeMap<>();
        RULES_BY_RULE_SET.forEach((ruleSet, rules) -> {
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            if (!PLATFORM.equals(versions.library())) {
                return;
            }
            final Set<Version> declared =
                    TYPES_BY_RELEASE.keySet().stream()
                            .filter(versions.range()::contains)
                            .collect(Collectors.toCollection(TreeSet::new));
            for (IDetectionRule<?> rule : rules) {
                final Set<Version> reached = REACHED_RELEASES.get(rule);
                if (!reached.equals(declared)) {
                    problems.computeIfAbsent(name(ruleSet), k -> new ArrayList<>())
                            .add(
                                    types(rule)
                                            + " can match in "
                                            + reached
                                            + ", the range is "
                                            + versions.range());
                }
            }
        });
        assertThat(problems).as("dotnet rule sets whose range is wrong").isEmpty();
    }

    @Test
    void frameworkRuleSetsNameOnlyTypesDotNetLacks() {
        final Map<String, List<String>> problems = new TreeMap<>();
        RULES_BY_RULE_SET.forEach((ruleSet, rules) -> {
            final boolean framework = FRAMEWORK.equals(RuleSets.versionsOf(ruleSet).library());
            for (IDetectionRule<?> rule : rules) {
                final List<String> types = types(rule);
                final boolean frameworkOnly =
                        !types.isEmpty()
                                && types.stream()
                                        .anyMatch(type ->
                                                FRAMEWORK_TYPES.contains(type)
                                                        && !OUT_OF_BAND.contains(type)
                                                        && TYPES_BY_RELEASE.values().stream()
                                                                .noneMatch(t -> t.contains(type)));
                if (framework != frameworkOnly) {
                    problems.computeIfAbsent(name(ruleSet), k -> new ArrayList<>())
                            .add(
                                    types
                                            + (framework
                                                    ? " also ships in .NET"
                                                    : " ships only in .NET Framework"));
                }
            }
        });
        assertThat(problems).as("rules in the wrong one of dotnet and dotnet-framework").isEmpty();
    }

    /** A bound must be a release this test checks, so it is the first with the API, not a guess. */
    @Test
    void boundsAreReleasesTheTestChecks() {
        final List<String> problems = new ArrayList<>();
        for (Class<?> ruleSet : RULES_BY_RULE_SET.keySet()) {
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            if (FRAMEWORK.equals(versions.library()) && !versions.isUnrestricted()) {
                problems.add(
                        name(ruleSet) + " bounds dotnet-framework, which has one release here");
            }
            versions.range()
                    .sinceVersion()
                    .filter(since -> !TYPES_BY_RELEASE.containsKey(since))
                    .ifPresent(since -> problems.add(name(ruleSet) + " since " + since));
            versions.range()
                    .untilVersion()
                    .filter(until -> !TYPES_BY_RELEASE.containsKey(until))
                    .ifPresent(until -> problems.add(name(ruleSet) + " until " + until));
        }
        assertThat(problems).as("bounds that are not a release in dotnet-ref.properties").isEmpty();
    }

    /**
     * Where every type the rule names ships, counting an out-of-band type as shipping everywhere. A
     * rule that names only .NET Framework types applies to no .NET release.
     */
    @Nonnull
    private static Set<Version> ownReleases(@Nonnull IDetectionRule<?> rule) {
        final List<String> types =
                types(rule).stream().filter(type -> !OUT_OF_BAND.contains(type)).toList();
        final Set<Version> releases = new TreeSet<>();
        TYPES_BY_RELEASE.forEach((release, shipped) -> {
            if (shipped.containsAll(types)) {
                releases.add(release);
            }
        });
        return releases;
    }

    /** The receiver and parameter types a rule names, without wildcards and C# keywords. */
    @Nonnull
    private static List<String> types(@Nonnull IDetectionRule<?> rule) {
        final List<String> types = new ArrayList<>();
        if (rule instanceof DetectionRule<?> detectionRule) {
            types.addAll(detectionRule.matchers().getInvokedObjectTypeStringsSerializable());
            detectionRule.parameters().stream()
                    .map(Parameter::getParameterType)
                    .forEach(types::add);
        } else if (rule instanceof MethodDetectionRule<?> methodDetectionRule) {
            types.addAll(methodDetectionRule.matchers().getInvokedObjectTypeStringsSerializable());
        }
        return types.stream()
                .filter(type -> !MethodMatcher.ANY.equals(type))
                .filter(type -> Character.isUpperCase(type.charAt(0)))
                .distinct()
                .toList();
    }

    private static void propagateReachedReleases(@Nonnull List<IDetectionRule<?>> roots) {
        OWN_RELEASES.keySet().forEach(rule -> REACHED_RELEASES.put(rule, new TreeSet<>()));
        final Deque<IDetectionRule<?>> pending = new ArrayDeque<>();
        for (IDetectionRule<?> root : roots) {
            if (OWN_RELEASES.containsKey(root)) {
                REACHED_RELEASES.get(root).addAll(OWN_RELEASES.get(root));
                pending.push(root);
            }
        }
        while (!pending.isEmpty()) {
            final IDetectionRule<?> rule = pending.pop();
            for (IDetectionRule<?> child : children(rule)) {
                if (!OWN_RELEASES.containsKey(child)) {
                    continue;
                }
                final Set<Version> added = new TreeSet<>(OWN_RELEASES.get(child));
                added.retainAll(REACHED_RELEASES.get(rule));
                if (REACHED_RELEASES.get(child).addAll(added)) {
                    pending.push(child);
                }
            }
        }
    }

    @Nonnull
    private static Set<String> simpleNames(@Nonnull Set<String> types) {
        return types.stream()
                .filter(type -> type.startsWith("System."))
                .map(type -> type.substring(type.lastIndexOf('.') + 1))
                .collect(Collectors.toCollection(TreeSet::new));
    }

    @Nonnull
    private static List<IDetectionRule<?>> children(@Nonnull IDetectionRule<?> rule) {
        final List<IDetectionRule<?>> children = new ArrayList<>(rule.nextDetectionRules());
        if (rule instanceof DetectionRule<?> detectionRule) {
            for (Parameter<?> parameter : detectionRule.parameters()) {
                children.addAll(parameter.getDetectionRules());
            }
        }
        return children;
    }

    @Nonnull
    private static List<IDetectionRule<?>> reachableRules(@Nonnull List<IDetectionRule<?>> roots) {
        final Set<IDetectionRule<?>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        final Deque<IDetectionRule<?>> stack = new ArrayDeque<>(roots);
        final List<IDetectionRule<?>> rules = new ArrayList<>();
        while (!stack.isEmpty()) {
            final IDetectionRule<?> rule = stack.pop();
            if (seen.add(rule)) {
                rules.add(rule);
                stack.addAll(children(rule));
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
