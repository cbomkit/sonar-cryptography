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
import com.google.gson.GsonBuilder;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.version.RuleSetVersions;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/** Explicit JVM entry point for exporting detector rules as a standalone JSON manifest. */
public final class RuleManifestExporter {
    private final Map<IDetectionRule<?>, String> ruleIds = new IdentityHashMap<>();
    private final List<Map<String, Object>> rules = new ArrayList<>();
    private final Map<Class<?>, Map<String, Object>> ruleSets = new LinkedHashMap<>();

    private static final Map<String, String> MODULE_REGISTRIES =
            Map.of(
                    "java", "com.ibm.plugin.rules.detection.JavaDetectionRules",
                    "python", "com.ibm.plugin.rules.detection.PythonDetectionRules",
                    "go", "com.ibm.plugin.rules.detection.GoDetectionRules",
                    "csharp", "com.ibm.plugin.rules.detection.CSharpDetectionRules");

    public static void main(String[] args) throws Exception {
        // The module identifies its complete registry and library filtering is optional.
        if (args.length != 8) {
            throw new IllegalArgumentException(
                    "Expected output, module, library filter, adapter, ecosystem, coordinates,"
                        + " revision, dirty");
        }
        new RuleManifestExporter().write(args);
    }

    @SuppressWarnings({"rawtypes", "unchecked"})
    private void write(String[] args) throws Exception {
        // Instantiate every registered rule in the selected language module.
        String registryName = MODULE_REGISTRIES.get(args[1]);
        if (registryName == null) {
            throw new IllegalArgumentException("Unknown language module " + args[1]);
        }
        Class<? extends DetectionRuleSet> registry =
                Class.forName(registryName).asSubclass(DetectionRuleSet.class);
        List<IDetectionRule<Object>> moduleRoots = RuleSets.rulesOf((Class) registry);
        String selectedLibrary = args[2].isEmpty() ? null : args[2];
        Set<String> availableLibraries = new TreeSet<>();
        List<String> rootIds = new ArrayList<>();
        Map<String, List<String>> libraryRoots = new LinkedHashMap<>();

        // Filter entry rules by library while retaining their complete dependency graphs.
        for (IDetectionRule<Object> rule : moduleRoots) {
            String library = library(rule);
            availableLibraries.add(library);
            if (selectedLibrary != null && !selectedLibrary.equals(library)) {
                continue;
            }
            String rootId = exportRule(rule);
            rootIds.add(rootId);
            libraryRoots.computeIfAbsent(library, ignored -> new ArrayList<>()).add(rootId);
        }
        if (selectedLibrary != null && rootIds.isEmpty()) {
            throw new IllegalArgumentException(
                    "Library "
                            + args[2]
                            + " has no roots in "
                            + args[1]
                            + ". Available library IDs: "
                            + availableLibraries);
        }

        // Describe each exported library without assigning guessed artifact coordinates.
        List<Map<String, Object>> libraries = new ArrayList<>();
        for (String library : libraryRoots.keySet()) {
            libraries.add(describeLibrary(library, args));
        }
        Map<String, Object> detector =
                Map.of(
                        "name",
                        "sonar-cryptography",
                        "revision",
                        args[6],
                        "dirty",
                        Boolean.parseBoolean(args[7]),
                        "ruleSet",
                        registryName);
        Map<String, Object> manifest = new LinkedHashMap<>();
        manifest.put("$schema", "urn:cbomkit:cribrate:rule-manifest:1");
        manifest.put("schemaVersion", 1);
        manifest.put("language", args[1]);
        manifest.put("libraries", libraries);
        manifest.put("libraryRoots", libraryRoots);
        manifest.put("detector", detector);
        manifest.put("roots", rootIds);
        manifest.put("rules", rules);
        manifest.put("ruleSets", new ArrayList<>(ruleSets.values()));

        // The launcher publishes this complete manifest atomically at the requested destination.
        Path output = Path.of(args[0]).toAbsolutePath();
        Files.createDirectories(output.getParent());
        Files.writeString(
                output,
                new GsonBuilder().serializeNulls().setPrettyPrinting().create().toJson(manifest));
    }

    private static String library(IDetectionRule<?> rule) {
        // A rule's library is the one its declaring set names in @LibraryVersions.
        Class<?> type =
                RuleSets.declaringRuleSet(rule)
                        .orElseThrow(() ->
                                new IllegalStateException(
                                        "A root rule was not built through RuleSets"));
        return RuleSets.versionsOf(type)
                .libraryId()
                .orElseThrow(() ->
                        new IllegalStateException(
                                type.getName() + " names no library in @LibraryVersions"));
    }

    private static Map<String, Object> describeLibrary(String id, String[] args) {
        // Known artifact identities live at this export boundary until richer library metadata
        // exists.
        String adapter = args[1];
        String ecosystem = "";
        String coordinates = "";
        if (id.equals("bcprov")) {
            adapter = "java";
            ecosystem = "maven";
            coordinates = "org.bouncycastle:bcprov-jdk18on";
        } else if (id.equals("cryptography")) {
            adapter = "python";
            ecosystem = "pypi";
            coordinates = "cryptography";
        }
        if (!args[3].isEmpty()) {
            adapter = args[3];
        }
        if (!args[4].isEmpty()) {
            ecosystem = args[4];
        }
        if (!args[5].isEmpty()) {
            coordinates = args[5];
        }
        if (ecosystem.isEmpty() != coordinates.isEmpty()) {
            throw new IllegalArgumentException(
                    "Artifact metadata needs both ecosystem and coordinates");
        }
        Map<String, Object> library = new LinkedHashMap<>();
        library.put("id", id);
        library.put("adapter", adapter);
        library.put(
                "artifact",
                ecosystem.isEmpty()
                        ? null
                        : Map.of("ecosystem", ecosystem, "coordinates", coordinates));
        return library;
    }

    private String exportRule(IDetectionRule<?> rule) {
        // Register before traversing edges to preserve shared nodes and guard against cycles.
        if (ruleIds.containsKey(rule)) {
            return ruleIds.get(rule);
        }
        String id = "rule-" + ruleIds.size();
        ruleIds.put(rule, id);
        Map<String, Object> entry = new LinkedHashMap<>();
        rules.add(entry);
        MethodMatcher<?> matcher;
        if (rule instanceof DetectionRule<?> detection) {
            matcher = detection.matchers();
            entry.put("argumentMode", "ordered");
            List<Map<String, Object>> parameters = new ArrayList<>();
            for (var parameter : detection.parameters()) {
                Map<String, Object> value = new LinkedHashMap<>();
                value.put("type", parameter.getParameterType());
                value.put("exact", parameter.shouldMatchExactTypes());
                value.put("name", parameter.getKeywordName().orElse(null));
                value.put("optional", parameter.isKeywordOptional());
                value.put(
                        "children",
                        parameter.getDetectionRules().stream().map(this::exportRule).toList());
                if (parameter instanceof DetectableParameter<?> detectable) {
                    value.put("factory", detectable.getiValueFactory().getClass().getName());
                }
                parameters.add(value);
            }
            entry.put("parameters", parameters);
        } else if (rule instanceof MethodDetectionRule<?> detection) {
            matcher = detection.matchers();
            entry.put("argumentMode", "any");
            entry.put("parameters", List.of());
        } else {
            throw new IllegalStateException("Unsupported rule kind " + rule.getClass().getName());
        }

        // Preserve the distinction between zero arguments, arbitrary arguments, and named binding.
        entry.put("id", id);
        entry.put("owners", matcher.getInvokedObjectTypeStringsSerializable());
        entry.put("names", matcher.getMethodNamesSerializable());
        entry.put("exactOwner", rule.shouldMatchExactTypes());
        entry.put("namedParameters", rule.hasNamedMethodParameters());
        entry.put("context", rule.detectionValueContext().getClass().getSimpleName());
        entry.put("contextProperties", rule.detectionValueContext().toString());
        entry.put("children", rule.nextDetectionRules().stream().map(this::exportRule).toList());
        entry.put("declaringRuleSet", declaringRuleSet(rule, id));
        return id;
    }

    private String declaringRuleSet(IDetectionRule<?> rule, String id) {
        // The engine selects a rule by the @LibraryVersions range of the set that declares it.
        Class<?> type =
                RuleSets.declaringRuleSet(rule)
                        .orElseThrow(() ->
                                new IllegalStateException(
                                        id + " was not built through RuleSets"));
        ruleSets.computeIfAbsent(type, RuleManifestExporter::describeRuleSet);
        return type.getName();
    }

    private static Map<String, Object> describeRuleSet(Class<?> type) {
        // cribrate reads a set without versions as a platform set, which runs for every selection.
        // Platform sets are written that way, so the manifest only holds while they have no bounds,
        // and a set that names no library, which a selection never runs, cannot be written at all.
        RuleSetVersions versions = RuleSets.versionsOf(type);
        if (versions.libraryId().isEmpty()) {
            throw new IllegalStateException(
                    type.getName() + " declares rules but names no library in @LibraryVersions");
        }
        Map<String, Object> ruleSet = new LinkedHashMap<>();
        ruleSet.put("id", type.getName());
        if (versions.platform()) {
            if (!versions.isUnrestricted()) {
                throw new IllegalStateException(
                        type.getName()
                                + " is a platform rule set with bounds, which the manifest"
                                + " cannot express");
            }
            return ruleSet;
        }
        versions.libraryId()
                .ifPresent(library -> {
                    Map<String, Object> range = new LinkedHashMap<>();
                    range.put("library", library);
                    range.put(
                            "since",
                            versions.range().sinceVersion().map(Object::toString).orElse(null));
                    range.put(
                            "until",
                            versions.range().untilVersion().map(Object::toString).orElse(null));
                    range.put("note", versions.note());
                    ruleSet.put("versions", range);
                });
        return ruleSet;
    }
}
