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

import com.ibm.engine.language.python.PythonExpressionResolver;
import com.ibm.engine.language.python.PythonLanguageSupport;
import com.ibm.engine.language.python.PythonNamedArgumentBinder;
import com.ibm.engine.language.python.PythonSemantic;
import com.ibm.engine.model.IAction;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DigestContext;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.engine.rule.version.Version;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.CallExpression;
import org.sonar.plugins.python.api.tree.Expression;
import org.sonar.plugins.python.api.tree.ListLiteral;
import org.sonar.plugins.python.api.tree.RegularArgument;
import org.sonar.plugins.python.api.tree.Tree;
import org.sonar.plugins.python.api.tree.Tuple;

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

    private static final IDetectionRule<Tree> GENERATE_UID =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("pydicom.uid")
                    .forMethods("generate_uid")
                    .shouldBeDetectedAs(Pydicom::uidHash)
                    .withAnyParameters()
                    .buildForContext(new DigestContext())
                    .withoutDependingDetectionRules();

    @Nonnull
    private static Optional<IAction<Tree>> uidHash(@Nonnull Tree tree) {
        if (!(tree instanceof CallExpression call)
                || call.arguments().size() > 2
                || call.arguments().stream().anyMatch(arg -> !(arg instanceof RegularArgument))) {
            return Optional.empty();
        }
        var prefix = PythonNamedArgumentBinder.findArgumentByKeyword("prefix", 0, call.arguments());
        var entropy =
                PythonNamedArgumentBinder.findArgumentByKeyword(
                        "entropy_srcs", 1, call.arguments());
        if (call.arguments().size()
                != (prefix.isPresent() ? 1 : 0) + (entropy.isPresent() ? 1 : 0)) {
            return Optional.empty();
        }
        Version release =
                LibrarySelections.current(PythonLanguageSupport.class)
                        .releaseOf("pydicom")
                        .orElse(RANDOM_SUFFIX);
        if (prefix.isPresent()
                && !validPrefix(((RegularArgument) prefix.get()).expression(), release)) {
            return Optional.empty();
        }
        Expression sources =
                entropy.map(RegularArgument.class::cast)
                        .map(RegularArgument::expression)
                        .flatMap(PythonExpressionResolver::traceVariable)
                        .orElse(null);
        boolean defaultSources =
                entropy.isEmpty() || (sources != null && sources.is(Tree.Kind.NONE));
        if (sources instanceof ListLiteral
                || sources instanceof Tuple
                || (defaultSources && release.compareTo(RANDOM_SUFFIX) < 0)) {
            return Optional.of(new ValueAction<>("SHA512", tree));
        }
        return Optional.empty();
    }

    private static boolean validPrefix(@Nonnull Expression prefix, @Nonnull Version release) {
        return PythonExpressionResolver.traceVariable(prefix)
                .map(value -> {
                    if (value.is(Tree.Kind.NONE)) {
                        return release.compareTo(UUID_PREFIX) < 0;
                    }
                    int limit = release.compareTo(RANDOM_SUFFIX) < 0 ? 63 : 54;
                    return PythonSemantic.resolveStringLiteral(value)
                            .filter(text ->
                                    text.length() <= limit && UID_PREFIX.matcher(text).matches())
                            .isPresent();
                })
                .orElse(false);
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(GENERATE_UID);
    }
}
