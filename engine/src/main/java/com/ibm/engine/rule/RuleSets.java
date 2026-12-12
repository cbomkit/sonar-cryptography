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
package com.ibm.engine.rule;

import com.ibm.engine.rule.version.RuleSetVersions;
import java.lang.reflect.Constructor;
import java.util.ArrayDeque;
import java.util.Collections;
import java.util.Deque;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Registry for {@link DetectionRuleSet} lists. Every set is built lazily and, once installed, is
 * shared by reference, so all callers see the same list instance — which is what keeps the rule
 * graph small (issue #476). Use {@link RuleSet#of(Class)} for context overrides. Under a race, two
 * threads may both build the same set; one result wins and is installed, and the other is
 * discarded.
 */
public final class RuleSets {

    private RuleSets() {
        // utility
    }

    private static final ClassValue<List<? extends IDetectionRule<?>>> DEFAULTS =
            new ClassValue<>() {
                @Override
                protected List<? extends IDetectionRule<?>> computeValue(Class<?> type) {
                    final List<? extends IDetectionRule<?>> rules =
                            List.copyOf(instantiate(type).buildRules());
                    recordOrigin(type, rules);
                    return rules;
                }
            };

    /**
     * The rule set each rule belongs to. A set may return rules it got from another set, so the
     * first set to return a rule is not necessarily the one that built it: sets are built depth
     * first, so a set that delegates is recorded after the set it delegates to, and {@code
     * putIfAbsent} keeps the inner one.
     */
    private static final Map<IDetectionRule<?>, Class<?>> ORIGINS =
            Collections.synchronizedMap(new IdentityHashMap<>());

    private static final Set<String> DECLARED_LIBRARIES = ConcurrentHashMap.newKeySet();

    /** Whether each declared id is a platform, so no id is declared as both. */
    private static final ConcurrentMap<String, Class<?>> PLATFORM_DECLARATIONS =
            new ConcurrentHashMap<>();

    private static final ConcurrentMap<String, Class<?>> LIBRARY_DECLARATIONS =
            new ConcurrentHashMap<>();

    private static void recordLibrary(@Nonnull Class<?> type) {
        final RuleSetVersions versions = versionsOf(type);
        versions.libraryId()
                .ifPresent(library -> {
                    final Class<?> other =
                            (versions.platform() ? LIBRARY_DECLARATIONS : PLATFORM_DECLARATIONS)
                                    .get(library);
                    if (other != null) {
                        throw new IllegalStateException(
                                type.getName()
                                        + " declares '"
                                        + library
                                        + "' as a "
                                        + (versions.platform() ? "platform" : "library")
                                        + ", but "
                                        + other.getName()
                                        + " declares it as a "
                                        + (versions.platform() ? "library" : "platform"));
                    }
                    (versions.platform() ? PLATFORM_DECLARATIONS : LIBRARY_DECLARATIONS)
                            .putIfAbsent(library, type);
                    DECLARED_LIBRARIES.add(library);
                });
    }

    private static void recordOrigin(
            @Nonnull Class<?> type, @Nonnull List<? extends IDetectionRule<?>> rules) {
        recordLibrary(type);
        // A set may keep helper rules (e.g. the init call that follows a constructor) in its
        // own fields and attach them to its rules directly, so they are never returned from any
        // buildRules(). They belong to this set too: record everything reachable from its rules
        // that no set claimed before. Rules taken from another set were built, and recorded, by
        // that set before this one, so they keep their origin.
        final Deque<IDetectionRule<?>> pending = new ArrayDeque<>(rules);
        while (!pending.isEmpty()) {
            final IDetectionRule<?> rule = pending.pop();
            if (ORIGINS.putIfAbsent(rule, type) != null) {
                continue;
            }
            pending.addAll(rule.nextDetectionRules());
            if (rule instanceof DetectionRule<?> detectionRule) {
                for (Parameter<?> parameter : detectionRule.parameters()) {
                    pending.addAll(parameter.getDetectionRules());
                }
            }
        }
    }

    /**
     * Returns the rule set that declares this rule, if the rule was built through {@link
     * #rulesOf(Class)}. Rules are shared by reference, so this identifies the set even when the
     * rule is reached through another set.
     */
    @Nonnull
    public static Optional<Class<?>> declaringRuleSet(@Nonnull IDetectionRule<?> rule) {
        return Optional.ofNullable(ORIGINS.get(rule));
    }

    /**
     * The libraries and platforms the rule sets built so far declare in {@code @LibraryVersions}.
     */
    @Nonnull
    public static Set<String> declaredLibraries() {
        return Set.copyOf(DECLARED_LIBRARIES);
    }

    @Nonnull
    public static RuleSetVersions versionsOfRule(@Nonnull IDetectionRule<?> rule) {
        return declaringRuleSet(rule).map(RuleSets::versionsOf).orElse(RuleSetVersions.NONE);
    }

    /**
     * The library or platform of the rule set that declares this rule, the one place a rule's
     * library is defined. Empty for a rule built outside the registry or in a set that names none.
     */
    @Nonnull
    public static Optional<String> libraryOf(@Nonnull IDetectionRule<?> rule) {
        return versionsOfRule(rule).libraryId();
    }

    /**
     * Returns the library and range a rule set declares with {@link
     * com.ibm.engine.rule.version.LibraryVersions}, or no library and an unbounded range if it
     * declares none.
     */
    @Nonnull
    public static RuleSetVersions versionsOf(@Nonnull Class<?> type) {
        return VERSIONS.get(type);
    }

    // read for every rule at every visited node while a selection is set
    private static final ClassValue<RuleSetVersions> VERSIONS =
            new ClassValue<>() {
                @Override
                protected RuleSetVersions computeValue(@Nonnull Class<?> type) {
                    return RuleSetVersions.of(type);
                }
            };

    @Nonnull
    @SuppressWarnings("unchecked")
    public static <T> List<IDetectionRule<T>> rulesOf(
            @Nonnull Class<? extends DetectionRuleSet<T>> type) {
        return (List<IDetectionRule<T>>) DEFAULTS.get(type);
    }

    private static final ConcurrentMap<CacheKey, List<? extends IDetectionRule<?>>> CONTEXTUAL =
            new ConcurrentHashMap<>();

    private record CacheKey(Class<?> type, Object overrides) {}

    @Nonnull
    @SuppressWarnings("unchecked")
    static <T, O> List<IDetectionRule<T>> rulesOf(
            @Nonnull Class<? extends ContextualDetectionRuleSet<T, O>> type,
            @Nullable O overrides) {
        if (overrides == null) {
            return (List<IDetectionRule<T>>) DEFAULTS.get(type);
        }
        CacheKey cacheKey = new CacheKey(type, overrides);

        List<? extends IDetectionRule<?>> cached = CONTEXTUAL.get(cacheKey);
        if (cached == null) {
            // Deliberately not computeIfAbsent: builds are recursive (a set asks the registry for
            // another set while it is being built) and a nested update throws
            // IllegalStateException.
            ContextualDetectionRuleSet<T, O> set =
                    (ContextualDetectionRuleSet<T, O>) instantiate(type);
            cached = List.copyOf(set.buildRules(overrides));
            recordOrigin(type, cached);
            List<? extends IDetectionRule<?>> raced = CONTEXTUAL.putIfAbsent(cacheKey, cached);
            if (raced != null) {
                cached = raced;
            }
        }
        return (List<IDetectionRule<T>>) cached;
    }

    @Nonnull
    static DetectionRuleSet<?> instantiate(@Nonnull Class<?> type) {
        try {
            Constructor<?> constructor = type.getDeclaredConstructor();
            constructor.setAccessible(true);
            return (DetectionRuleSet<?>) constructor.newInstance();
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(
                    type.getName()
                            + " could not be instantiated; it needs an accessible no-argument"
                            + " constructor",
                    e);
        }
    }
}
