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
import com.ibm.engine.rule.version.Version;
import com.ibm.plugin.rules.detection.GoDetectionRules;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.HashMap;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.sonar.plugins.go.api.Tree;

/**
 * Checks the {@code go} rule sets' ranges against the API each Go release adds, read from Go's own
 * {@code api/go1.N.txt} files (pinned in {@code go-api.properties}).
 *
 * <p>A rule names a standard-library symbol by its package and name: a package function, variable
 * or type ({@code crypto/mlkem.GenerateKey768}), a method of one of its types ({@code
 * mlkem.DecapsulationKey768.Decapsulate}), or a struct type with the fields it reads ({@code
 * crypto/tls.Config} with {@code MinVersion}). A rule applies to the releases that have that
 * symbol, and a rule reached only through others also only where one of those applies. A set's
 * range must hold exactly the releases its rules apply to, as {@code BouncyCastleVersionRangeTest}
 * requires for {@code bcprov}: a wider range would claim releases without the API, a narrower one
 * would skip releases with it.
 *
 * <p>Only releases from {@link #OLDEST} on are checked. From Go 1.21 the {@code go} directive in
 * {@code go.mod} is a minimum the toolchain enforces, so a project's declared release bounds the
 * API it can use; before, it was advisory. Earlier API files still count toward which symbols
 * exist.
 */
class GoPlatformRangeTest {

    private static final String PLATFORM = "go";
    private static final Version OLDEST = Version.of("1.21");
    private static final String MANIFEST = "/go-api.properties";
    private static final Path DIRECTORY = Path.of("target/go-api");

    /** A feature line: its package, and the function, variable, type, method or field it adds. */
    private static final Pattern FEATURE =
            Pattern.compile(
                    "^pkg (?<pkg>[\\w/]+)(?: \\([^)]*\\))?, (?:"
                            + "(?:func|var|const) (?<name>\\w+)"
                            + "|method \\(\\*?(?<recv>\\w+)(?:\\[[^]]*])?\\) (?<method>\\w+)"
                            + "|type (?<type>\\w+)(?:\\[[^]]*])? (?:struct, (?<field>\\w+)"
                            + "|interface, (?<imethod>\\w+)|.*)"
                            + ")");

    /**
     * Go releases, each with every standard-library symbol it has, e.g. {@code
     * crypto/aes.NewCipher}.
     */
    private static final Map<Version, Set<String>> SYMBOLS_BY_RELEASE = new LinkedHashMap<>();

    private static final Map<IDetectionRule<Tree>, Set<Version>> OWN_RELEASES =
            new IdentityHashMap<>();
    private static final Map<IDetectionRule<Tree>, Set<Version>> REACHED_RELEASES =
            new IdentityHashMap<>();
    private static final Map<Class<?>, List<IDetectionRule<Tree>>> RULES_BY_RULE_SET =
            new LinkedHashMap<>();

    @BeforeAll
    static void loadReleasesAndRules() {
        final Map<String, String> packagesByName = new HashMap<>();
        final Set<String> symbols = new TreeSet<>();
        for (Map.Entry<Version, Path> release : releases().entrySet()) {
            for (String line : lines(release.getValue())) {
                final Matcher feature = FEATURE.matcher(line);
                if (!feature.find()) {
                    continue;
                }
                final String pkg = feature.group("pkg");
                packagesByName.putIfAbsent(pkg.substring(pkg.lastIndexOf('/') + 1), pkg);
                symbols.addAll(symbolsOf(feature, pkg));
            }
            // every release has what earlier ones had, as Go's compatibility promise holds
            if (release.getKey().compareTo(OLDEST) >= 0) {
                SYMBOLS_BY_RELEASE.put(release.getKey(), Set.copyOf(symbols));
            }
        }
        final List<IDetectionRule<Tree>> roots = RuleSets.rulesOf(GoDetectionRules.class);
        for (IDetectionRule<Tree> rule : reachableRules(roots)) {
            final Class<?> ruleSet = RuleSets.declaringRuleSet(rule).orElseThrow();
            if (!PLATFORM.equals(RuleSets.versionsOf(ruleSet).library())) {
                continue;
            }
            RULES_BY_RULE_SET.computeIfAbsent(ruleSet, k -> new ArrayList<>()).add(rule);
            OWN_RELEASES.put(rule, ownReleases(rule, packagesByName));
        }
        propagateReachedReleases(roots);
    }

    @Test
    void everyRuleNamesASymbolOfSomeRelease() {
        final List<String> unknown = new ArrayList<>();
        OWN_RELEASES.forEach((rule, releases) -> {
            if (releases.isEmpty()) {
                unknown.add(symbols(rule).toString());
            }
        });
        assertThat(unknown)
                .as("rules naming a standard-library symbol no Go release has")
                .isEmpty();
    }

    @Test
    void ruleSetsMatchExactlyTheReleasesInTheirRange() {
        final Map<String, List<String>> problems = new TreeMap<>();
        RULES_BY_RULE_SET.forEach((ruleSet, rules) -> {
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            final Set<Version> declared = new TreeSet<>();
            SYMBOLS_BY_RELEASE.keySet().stream()
                    .filter(versions.range()::contains)
                    .forEach(declared::add);
            for (IDetectionRule<Tree> rule : rules) {
                final Set<Version> reached = REACHED_RELEASES.get(rule);
                if (!reached.isEmpty() && !reached.equals(declared)) {
                    problems.computeIfAbsent(name(ruleSet), k -> new ArrayList<>())
                            .add(
                                    symbols(rule)
                                            + " can match from "
                                            + reached.iterator().next()
                                            + ", the range is "
                                            + versions.range());
                }
            }
        });
        assertThat(problems).as("go rule sets whose range is wrong").isEmpty();
    }

    /** A bound must be a release this test checks, so it is the first with the API, not a guess. */
    @Test
    void boundsAreReleasesTheTestChecks() {
        final Set<Version> releases = SYMBOLS_BY_RELEASE.keySet();
        final List<String> problems = new ArrayList<>();
        for (Class<?> ruleSet : RULES_BY_RULE_SET.keySet()) {
            final RuleSetVersions versions = RuleSets.versionsOf(ruleSet);
            versions.range()
                    .sinceVersion()
                    .filter(since -> !releases.contains(since))
                    .ifPresent(since -> problems.add(name(ruleSet) + " since " + since));
            versions.range()
                    .untilVersion()
                    .filter(until -> !releases.contains(until))
                    .ifPresent(until -> problems.add(name(ruleSet) + " until " + until));
        }
        assertThat(problems).as("bounds that are not a release in go-api.properties").isEmpty();
    }

    /** {@code go1.txt} is Go 1.0, {@code go1.N.txt} Go 1.N; in release order. */
    @Nonnull
    private static Map<Version, Path> releases() {
        final Properties pins = new Properties();
        try (InputStream in = GoPlatformRangeTest.class.getResourceAsStream(MANIFEST)) {
            pins.load(in);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        final Map<Version, Path> releases = new TreeMap<>();
        for (String file : pins.stringPropertyNames()) {
            final Matcher name = Pattern.compile("go1(?:\\.(\\d+))?\\.txt").matcher(file);
            assertThat(name.matches()).as("not a Go API file: %s", file).isTrue();
            final Path path = DIRECTORY.resolve(file);
            assertThat(path)
                    .as("%s is missing; run `mvn -pl go generate-test-resources` to fetch it", path)
                    .isRegularFile();
            releases.put(Version.of("1." + (name.group(1) == null ? "0" : name.group(1))), path);
        }
        return releases;
    }

    /** The symbols one feature line adds; a method also counts toward an interface's methods. */
    @Nonnull
    private static List<String> symbolsOf(@Nonnull Matcher feature, @Nonnull String pkg) {
        final String name = feature.group("name");
        if (name != null) {
            return List.of(pkg + "." + name);
        }
        final String receiver = feature.group("recv");
        if (receiver != null) {
            return List.of(pkg + "." + receiver + "." + feature.group("method"));
        }
        final String type = feature.group("type");
        final String member =
                feature.group("field") != null ? feature.group("field") : feature.group("imethod");
        return member == null
                ? List.of(pkg + "." + type)
                : List.of(pkg + "." + type, pkg + "." + type + "." + member);
    }

    /** The releases that have every symbol the rule names. */
    @Nonnull
    private static Set<Version> ownReleases(
            @Nonnull IDetectionRule<Tree> rule, @Nonnull Map<String, String> packagesByName) {
        final List<String> symbols = new ArrayList<>();
        for (String symbol : symbols(rule)) {
            final String resolved = resolve(symbol, packagesByName);
            if (resolved != null) {
                symbols.add(resolved);
            }
        }
        final Set<Version> releases = new TreeSet<>();
        SYMBOLS_BY_RELEASE.forEach((release, known) -> {
            if (known.containsAll(symbols)) {
                releases.add(release);
            }
        });
        return releases;
    }

    /**
     * {@code crypto/aes.NewCipher} as written; {@code *mlkem.EncapsulationKey768.Encapsulate} as
     * {@code crypto/mlkem.EncapsulationKey768.Encapsulate}. A module's symbol is not the standard
     * library's, so it resolves to nothing.
     */
    @Nullable private static String resolve(
            @Nonnull String symbol, @Nonnull Map<String, String> packagesByName) {
        final String bare = symbol.replaceFirst("^[*\\[\\]]+", "");
        if (bare.contains("/")) {
            return bare.substring(0, bare.indexOf('/')).contains(".") ? null : bare;
        }
        final int dot = bare.indexOf('.');
        final String pkg = packagesByName.get(bare.substring(0, dot));
        return pkg == null ? null : pkg + bare.substring(dot);
    }

    /**
     * The symbols a rule names: for each receiver, each method, or for a constructor the type and
     * the fields it reads.
     */
    @Nonnull
    private static List<String> symbols(@Nonnull IDetectionRule<?> rule) {
        final List<String> owners;
        final List<String> methods;
        final List<String> fields = new ArrayList<>();
        if (rule instanceof DetectionRule<?> detectionRule) {
            owners = detectionRule.matchers().getInvokedObjectTypeStringsSerializable();
            methods = detectionRule.matchers().getMethodNamesSerializable();
            detectionRule.parameters().stream()
                    .map(Parameter::getParameterType)
                    .filter(type -> type.matches("[A-Z]\\w*"))
                    .forEach(fields::add);
        } else if (rule instanceof MethodDetectionRule<?> methodDetectionRule) {
            owners = methodDetectionRule.matchers().getInvokedObjectTypeStringsSerializable();
            methods = methodDetectionRule.matchers().getMethodNamesSerializable();
        } else {
            return List.of();
        }
        final List<String> symbols = new ArrayList<>();
        for (String owner : owners) {
            for (String method : methods) {
                if ("<init>".equals(method)) {
                    symbols.add(owner);
                    fields.forEach(field -> symbols.add(owner + "." + field));
                } else {
                    symbols.add(owner + "." + method);
                }
            }
        }
        return symbols;
    }

    private static void propagateReachedReleases(@Nonnull List<IDetectionRule<Tree>> roots) {
        OWN_RELEASES.keySet().forEach(rule -> REACHED_RELEASES.put(rule, new TreeSet<>()));
        final Deque<IDetectionRule<Tree>> pending = new ArrayDeque<>();
        for (IDetectionRule<Tree> root : roots) {
            if (OWN_RELEASES.containsKey(root)) {
                REACHED_RELEASES.get(root).addAll(OWN_RELEASES.get(root));
                pending.push(root);
            }
        }
        while (!pending.isEmpty()) {
            final IDetectionRule<Tree> rule = pending.pop();
            for (IDetectionRule<Tree> child : children(rule)) {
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
    private static List<String> lines(@Nonnull Path file) {
        try {
            return Files.readAllLines(file);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    @Nonnull
    private static String name(@Nonnull Class<?> ruleSet) {
        final Class<?> outer = ruleSet.getEnclosingClass();
        return outer == null
                ? ruleSet.getSimpleName()
                : outer.getSimpleName() + "." + ruleSet.getSimpleName();
    }
}
