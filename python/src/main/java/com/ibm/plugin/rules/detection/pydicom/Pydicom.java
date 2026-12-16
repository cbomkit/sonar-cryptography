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
package com.ibm.plugin.rules.detection.pydicom;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.language.python.PythonConditionalAction;
import com.ibm.engine.language.python.PythonLanguageSupport;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.engine.rule.version.Version;
import java.util.List;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * {@code generate_uid} hashes the joined entropy sources, including an empty list. With no release
 * selected, report only calls that hash across releases. A None prefix selects UUIDs since 1.3;
 * omitted or None entropy selects a random suffix instead of a hash since 3.0.
 */
@LibraryVersions(library = "pydicom", note = "generate_uid in pydicom.uid")
public final class Pydicom extends DetectionRuleSet<Tree> {

    private static final Version UUID_PREFIX = Version.of("1.3");
    private static final Version RANDOM_SUFFIX = Version.of("3.0");
    private static final Pattern UID_PREFIX = Pattern.compile("(?:(?:0|[1-9][0-9]*)\\.)+");
    private static final String PREFIX = "prefix";
    private static final String ENTROPY = "entropy_srcs";

    private static final IDetectionRule<Tree> GENERATE_UID =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("pydicom.uid")
                    .forMethods("generate_uid")
                    .shouldBeDetectedAs(new PythonConditionalAction("SHA512", Pydicom::usesHash))
                    .withOptionalNamedMethodParameter(PREFIX, ANY)
                    .withOptionalNamedMethodParameter(ENTROPY, ANY)
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    private static boolean usesHash(@Nonnull PythonConditionalAction.Arguments arguments) {
        Version release =
                LibrarySelections.current(PythonLanguageSupport.class)
                        .releaseOf("pydicom")
                        .orElse(RANDOM_SUFFIX);
        boolean hashesByDefault = release.compareTo(RANDOM_SUFFIX) < 0;
        int prefixLimit = hashesByDefault ? 63 : 54;
        boolean validPrefix =
                arguments.isOmitted(PREFIX)
                        || (arguments.isNone(PREFIX) && release.compareTo(UUID_PREFIX) < 0)
                        || arguments
                                .string(PREFIX)
                                .filter(text ->
                                        text.length() <= prefixLimit
                                                && UID_PREFIX.matcher(text).matches())
                                .isPresent();
        return validPrefix
                && (arguments.isStringSequence(ENTROPY)
                        || (hashesByDefault
                                && (arguments.isOmitted(ENTROPY) || arguments.isNone(ENTROPY))));
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(GENERATE_UID);
    }
}
