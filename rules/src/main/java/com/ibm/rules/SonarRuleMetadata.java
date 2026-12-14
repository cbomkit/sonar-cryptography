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
package com.ibm.rules;

import com.google.gson.Gson;
import com.google.gson.JsonParseException;
import java.io.IOException;
import java.io.InputStreamReader;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.sonar.api.issue.impact.Severity;
import org.sonar.api.issue.impact.SoftwareQuality;
import org.sonar.api.rule.RuleScope;
import org.sonar.api.rule.RuleStatus;
import org.sonar.api.rules.CleanCodeAttribute;
import org.sonar.api.rules.RuleType;
import org.sonar.api.server.rule.RulesDefinition.NewRepository;
import org.sonar.api.server.rule.RulesDefinition.NewRule;
import org.sonar.api.server.rule.RulesDefinitionAnnotationLoader;
import org.sonar.check.Rule;

public final class SonarRuleMetadata {

    private static final Gson GSON = new Gson();

    private SonarRuleMetadata() {}

    public static void load(
            @Nonnull NewRepository repository,
            @Nonnull List<Class<?>> checks,
            @Nonnull String resourceBasePath) {
        RulesDefinitionAnnotationLoader annotationLoader = new RulesDefinitionAnnotationLoader();

        for (Class<?> checkClass : checks) {
            // Let Sonar register the rule key and parameters from the check class.
            Rule annotation = checkClass.getAnnotation(Rule.class);
            if (annotation == null) {
                throw new IllegalStateException("Missing @Rule on " + checkClass.getName());
            }
            String ruleKey = annotation.key();
            annotationLoader.load(repository, checkClass);
            NewRule rule = repository.rule(ruleKey);
            if (rule == null) {
                throw new IllegalStateException("Rule was not registered: " + ruleKey);
            }

            // Use the rule key to find its HTML description and JSON metadata.
            String resourcePath = resourceBasePath + "/" + ruleKey;
            URL description = requiredResource(checkClass, resourcePath + ".html");
            URL metadataResource = requiredResource(checkClass, resourcePath + ".json");
            Metadata metadata = readMetadata(metadataResource);
            rule.setHtmlDescription(description);
            applyMetadata(rule, metadata);
        }
    }

    @Nonnull
    private static URL requiredResource(@Nonnull Class<?> checkClass, @Nonnull String path) {
        URL resource = checkClass.getResource(path);
        if (resource == null) {
            throw new IllegalStateException("Missing rule resource " + path);
        }
        return resource;
    }

    @Nonnull
    private static Metadata readMetadata(@Nonnull URL resource) {
        // Require a metadata object so parsing errors point back to the rule resource.
        try (var reader = new InputStreamReader(resource.openStream(), StandardCharsets.UTF_8)) {
            Metadata metadata = GSON.fromJson(reader, Metadata.class);
            if (metadata == null) {
                throw new IllegalStateException("Missing rule metadata in " + resource);
            }
            return metadata;
        } catch (IOException | JsonParseException e) {
            throw new IllegalStateException("Cannot read rule metadata " + resource, e);
        }
    }

    private static void applyMetadata(@Nonnull NewRule rule, @Nonnull Metadata metadata) {
        // Publish the rule title and classification.
        rule.setName(metadata.title());
        rule.setType(RuleType.valueOf(metadata.type().toUpperCase(Locale.ROOT)));
        rule.setSeverity(metadata.defaultSeverity().toUpperCase(Locale.ROOT));
        rule.setStatus(RuleStatus.valueOf(metadata.status().toUpperCase(Locale.ROOT)));
        String[] tags = metadata.tags();
        rule.setTags(tags == null ? new String[0] : tags);

        // Apply scope and remediation when the rule's JSON defines them.
        String scope = metadata.scope();
        if (scope != null) {
            String scopeName = scope.toUpperCase(Locale.ROOT);
            rule.setScope(RuleScope.valueOf("TESTS".equals(scopeName) ? "TEST" : scopeName));
        }
        Remediation remediation = metadata.remediation();
        if (remediation != null) {
            rule.setDebtRemediationFunction(
                    rule.debtRemediationFunctions().constantPerIssue(remediation.constantCost()));
        }

        // Publish the Clean Code attribute and impacts when the rule defines them.
        CleanCode code = metadata.code();
        if (code != null) {
            applyCleanCode(rule, code);
        }
    }

    private static void applyCleanCode(@Nonnull NewRule rule, @Nonnull CleanCode code) {
        // Register the Clean Code attribute before publishing its quality impacts.
        rule.setCleanCodeAttribute(CleanCodeAttribute.valueOf(code.attribute()));

        // Apply the declared severity for each software quality.
        for (Map.Entry<String, String> impact : code.impacts().entrySet()) {
            SoftwareQuality quality = SoftwareQuality.valueOf(impact.getKey());
            Severity severity = Severity.valueOf(impact.getValue());
            rule.addDefaultImpact(quality, severity);
        }
    }

    private record Metadata(
            @Nonnull String title,
            @Nonnull String type,
            @Nonnull String defaultSeverity,
            @Nonnull String status,
            @Nullable String scope,
            @Nullable String[] tags,
            @Nullable Remediation remediation,
            @Nullable CleanCode code) {}

    private record Remediation(@Nonnull String constantCost) {}

    private record CleanCode(@Nonnull String attribute, @Nonnull Map<String, String> impacts) {}
}
