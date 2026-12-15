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
package com.ibm.plugin.rules.detection.bc;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.Parameter;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.RuleSetVersions;
import com.ibm.engine.rule.version.Version;
import java.io.File;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.jar.JarEntry;
import java.util.jar.JarFile;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.java.api.tree.Tree;

/**
 * Checks every Bouncy Castle rule against the classes each release actually ships, for every
 * release in {@link BouncyCastleJars#RELEASES}.
 *
 * <p>A rule is taken to apply to the releases that ship every Bouncy Castle type it names, as a
 * type it is invoked on or as a parameter type, so a class that moved is named by one rule per
 * package. A rule reached only through other rules applies, moreover, only where one of those does.
 * A rule set annotated with {@link com.ibm.engine.rule.version.LibraryVersions} must contain only
 * rules that apply to exactly the releases of its range: to every one, so the range is not wider
 * than the rules, and to none outside, so skipping the set outside its range loses nothing. A rule
 * set without the annotation targets every release, so its rules must name only types every release
 * ships.
 */
class BouncyCastleVersionRangeTest {

    private static final String LIBRARY = "bcprov";

    private static final Map<Version, Set<String>> CLASSES_BY_RELEASE = new LinkedHashMap<>();

    /** Every reachable rule, by the rule set that declares it. */
    private static final Map<Class<?>, List<IDetectionRule<Tree>>> RULES_BY_RULE_SET =
            new LinkedHashMap<>();

    /** The releases each rule can match in, judged by its own types alone. */
    private static final Map<IDetectionRule<Tree>, Set<Version>> OWN_RELEASES =
            new IdentityHashMap<>();

    /** The releases each rule can match in, also counting the rules it is reached through. */
    private static final Map<IDetectionRule<Tree>, Set<Version>> REACHED_RELEASES =
            new IdentityHashMap<>();

    @BeforeAll
    static void loadReleasesAndRules() {
        for (String release : BouncyCastleJars.RELEASES) {
            CLASSES_BY_RELEASE.put(
                    Version.of(release),
                    classesIn(BouncyCastleJars.release(release).iterator().next()));
        }
        final List<IDetectionRule<Tree>> roots = RuleSets.rulesOf(BouncyCastleDetectionRules.class);
        for (IDetectionRule<Tree> rule : reachableRules(roots)) {
            final Class<?> ruleSet =
                    RuleSets.declaringRuleSet(rule)
                            .orElseThrow(() ->
                                    new AssertionError(
                                            "rule not built through RuleSets: " + owners(rule)));
            RULES_BY_RULE_SET.computeIfAbsent(ruleSet, k -> new ArrayList<>()).add(rule);
            OWN_RELEASES.put(rule, ownReleases(rule));
        }
        propagateReachedReleases(roots);
    }

    @Test
    void annotatedRuleSetsMatchExactlyTheReleasesInTheirRange() {
        final List<String> problems = new ArrayList<>();
        RULES_BY_RULE_SET.forEach((ruleSet, rules) -> {
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            if (versions.isUnrestricted() || !LIBRARY.equals(versions.library())) {
                return;
            }
            final Set<Version> declared = new TreeSet<>();
            CLASSES_BY_RELEASE.keySet().stream()
                    .filter(versions.range()::contains)
                    .forEach(declared::add);
            for (IDetectionRule<Tree> rule : rules) {
                final Set<Version> reached = REACHED_RELEASES.get(rule);
                if (!reached.equals(declared)) {
                    problems.add(
                            name(ruleSet)
                                    + " declares "
                                    + versions.range()
                                    + " but "
                                    + types(rule)
                                    + " can match in "
                                    + reached);
                }
            }
        });
        assertThat(problems).as("rule sets whose range is wrong").isEmpty();
    }

    @Test
    void unannotatedRuleSetsMatchOnlyClassesEveryReleaseShips() {
        final Map<String, List<String>> problems = new TreeMap<>();
        RULES_BY_RULE_SET.forEach((ruleSet, rules) -> {
            if (!RuleSets.versionsOf(ruleSet).isUnrestricted()) {
                return;
            }
            for (IDetectionRule<Tree> rule : rules) {
                final Set<Version> own = OWN_RELEASES.get(rule);
                if (own.size() != CLASSES_BY_RELEASE.size()) {
                    problems.computeIfAbsent(name(ruleSet), k -> new ArrayList<>())
                            .add(types(rule) + " can match only in " + own);
                }
            }
        });
        assertThat(problems)
                .as(
                        "rule sets matching a class some release lacks; give them a"
                                + " @LibraryVersions range")
                .isEmpty();
    }

    /**
     * Every Bouncy Castle rule set names its library, so a selection without {@code bcprov} skips
     * all of them, not only those limited to some releases.
     */
    @Test
    void everyRuleSetNamesTheLibrary() {
        final List<String> untagged = new ArrayList<>();
        for (Class<?> ruleSet : bouncyCastleRuleSets()) {
            if (!LIBRARY.equals(RuleSets.versionsOf(ruleSet).library())) {
                untagged.add(name(ruleSet));
            }
        }
        assertThat(untagged)
                .as("rule sets without @LibraryVersions(library = \"bcprov\")")
                .isEmpty();
    }

    /** Also those no rule reaches, and the registry itself. */
    @Nonnull
    private static Set<Class<?>> bouncyCastleRuleSets() {
        final Set<Class<?>> ruleSets = new HashSet<>(RULES_BY_RULE_SET.keySet());
        ruleSets.add(BouncyCastleDetectionRules.class);
        final Deque<Class<?>> pending = new ArrayDeque<>(ruleSets);
        while (!pending.isEmpty()) {
            for (Class<?> nested : pending.pop().getDeclaredClasses()) {
                if (DetectionRuleSet.class.isAssignableFrom(nested) && ruleSets.add(nested)) {
                    pending.add(nested);
                }
            }
        }
        return ruleSets;
    }

    /**
     * A bound must be a release this test checks: the first one with the API, or the first one
     * without it. An {@code until} past the newest release would be a guess that each new release
     * has to push further, so a range stays open as long as the newest release has the API.
     */
    @Test
    void boundsAreReleasesTheTestChecks() {
        final Set<Version> releases = CLASSES_BY_RELEASE.keySet();
        final List<String> problems = new ArrayList<>();
        for (Class<?> ruleSet : RULES_BY_RULE_SET.keySet()) {
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            if (!LIBRARY.equals(versions.library())) {
                continue;
            }
            versions.range()
                    .sinceVersion()
                    .filter(since -> !releases.contains(since))
                    .ifPresent(since -> problems.add(name(ruleSet) + " since " + since));
            versions.range()
                    .untilVersion()
                    .filter(until -> !releases.contains(until))
                    .ifPresent(until -> problems.add(name(ruleSet) + " until " + until));
        }
        assertThat(problems)
                .as("bounds that are not a release in BouncyCastleJars.RELEASES")
                .isEmpty();
    }

    /**
     * A nested range set only takes effect through the set enclosing it, which has to list it. One
     * it does not list, or one without rules, is never reached, so its classes go undetected.
     */
    @Test
    void everyNestedRuleSetIsReached() {
        final Set<Class<?>> reached = RULES_BY_RULE_SET.keySet();
        final List<String> unreached = new ArrayList<>();
        for (Class<?> ruleSet : Set.copyOf(reached)) {
            final Class<?> outer =
                    ruleSet.getEnclosingClass() != null ? ruleSet.getEnclosingClass() : ruleSet;
            for (Class<?> nested : outer.getDeclaredClasses()) {
                if (DetectionRuleSet.class.isAssignableFrom(nested) && !reached.contains(nested)) {
                    unreached.add(name(nested));
                }
            }
        }
        assertThat(unreached).as("nested rule sets no rule reaches").isEmpty();
        assertThat(reached)
                .filteredOn(type -> !RuleSets.versionsOf(type).isUnrestricted())
                .isNotEmpty();
    }

    /** Where every Bouncy Castle type the rule names exists; an array names its element type. */
    @Nonnull
    private static Set<Version> ownReleases(@Nonnull IDetectionRule<Tree> rule) {
        final List<String> types =
                Stream.concat(owners(rule).stream(), parameterTypes(rule).stream())
                        .filter(BouncyCastleVersionRangeTest::isBouncyCastle)
                        .map(type -> type.replace("[]", ""))
                        .toList();
        final Set<Version> releases = new TreeSet<>();
        CLASSES_BY_RELEASE.forEach((release, classes) -> {
            if (classes.containsAll(types)) {
                releases.add(release);
            }
        });
        return releases;
    }

    /**
     * A top-level rule can match wherever its own types exist; a rule reached from others only
     * where its own types exist and one of the rules reaching it can match.
     */
    private static void propagateReachedReleases(@Nonnull List<IDetectionRule<Tree>> roots) {
        OWN_RELEASES.keySet().forEach(rule -> REACHED_RELEASES.put(rule, new TreeSet<>()));
        final Deque<IDetectionRule<Tree>> pending = new ArrayDeque<>();
        for (IDetectionRule<Tree> root : roots) {
            REACHED_RELEASES.get(root).addAll(OWN_RELEASES.get(root));
            pending.push(root);
        }
        while (!pending.isEmpty()) {
            final IDetectionRule<Tree> rule = pending.pop();
            final Set<Version> reached = REACHED_RELEASES.get(rule);
            for (IDetectionRule<Tree> child : children(rule)) {
                final Set<Version> added = new TreeSet<>(OWN_RELEASES.get(child));
                added.retainAll(reached);
                if (REACHED_RELEASES.get(child).addAll(added)) {
                    pending.push(child);
                }
            }
        }
    }

    private static boolean isBouncyCastle(@Nonnull String type) {
        return type.startsWith("org.bouncycastle.");
    }

    @Nonnull
    private static List<String> parameterTypes(@Nonnull IDetectionRule<?> rule) {
        if (rule instanceof DetectionRule<?> detectionRule) {
            return detectionRule.parameters().stream().map(Parameter::getParameterType).toList();
        }
        return List.of();
    }

    @Nonnull
    private static String types(@Nonnull IDetectionRule<?> rule) {
        final List<String> parameters =
                parameterTypes(rule).stream()
                        .filter(BouncyCastleVersionRangeTest::isBouncyCastle)
                        .toList();
        return owners(rule) + (parameters.isEmpty() ? "" : " with " + parameters);
    }

    @Nonnull
    private static String name(@Nonnull Class<?> ruleSet) {
        final Class<?> outer = ruleSet.getEnclosingClass();
        return outer == null
                ? ruleSet.getSimpleName()
                : outer.getSimpleName() + "." + ruleSet.getSimpleName();
    }

    @Nonnull
    private static List<IDetectionRule<Tree>> children(@Nonnull IDetectionRule<Tree> rule) {
        final List<IDetectionRule<Tree>> children = new ArrayList<>(rule.nextDetectionRules());
        if (rule instanceof DetectionRule<Tree> detectionRule) {
            for (Parameter<Tree> parameter : detectionRule.parameters()) {
                children.addAll(parameter.getDetectionRules());
            }
        }
        return children;
    }

    @Nonnull
    private static List<IDetectionRule<Tree>> reachableRules(
            @Nonnull List<IDetectionRule<Tree>> roots) {
        final Set<IDetectionRule<?>> seen = Collections.newSetFromMap(new IdentityHashMap<>());
        final Deque<IDetectionRule<Tree>> stack = new ArrayDeque<>(roots);
        final List<IDetectionRule<Tree>> rules = new ArrayList<>();
        while (!stack.isEmpty()) {
            final IDetectionRule<Tree> rule = stack.pop();
            if (seen.add(rule)) {
                rules.add(rule);
                stack.addAll(children(rule));
            }
        }
        return rules;
    }

    @Nonnull
    private static List<String> owners(@Nonnull IDetectionRule<?> rule) {
        if (rule instanceof DetectionRule<?> detectionRule) {
            return detectionRule.matchers().getInvokedObjectTypeStringsSerializable();
        } else if (rule instanceof MethodDetectionRule<?> methodDetectionRule) {
            return methodDetectionRule.matchers().getInvokedObjectTypeStringsSerializable();
        }
        return List.of();
    }

    /** Class names in a jar, with nested classes written {@code Outer$Inner} as rules do. */
    @Nonnull
    private static Set<String> classesIn(@Nonnull File jar) {
        final Set<String> classes = new HashSet<>();
        try (JarFile jarFile = new JarFile(jar)) {
            for (JarEntry entry : Collections.list(jarFile.entries())) {
                final String name = entry.getName();
                if (name.endsWith(".class") && !name.startsWith("META-INF/")) {
                    classes.add(
                            name.substring(0, name.length() - ".class".length()).replace('/', '.'));
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return classes;
    }
}
