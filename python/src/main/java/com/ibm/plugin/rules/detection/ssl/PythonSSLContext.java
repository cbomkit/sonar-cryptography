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
package com.ibm.plugin.rules.detection.ssl;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.language.python.PythonArgumentTrace;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.model.factory.ProtocolFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/** Dependent rules: creating an SSL context alone does not establish that a connection uses it. */
@LibraryVersions(library = "python", platform = true, note = "standard library ssl module")
public final class PythonSSLContext extends DetectionRuleSet<Tree> {

    private static final List<IDetectionRule<Tree>> BOUNDS =
            List.of(
                    PythonArgumentTrace.attribute(
                            "minimum_version",
                            new ProtocolFactory<>(),
                            new ProtocolContext(Map.of("bound", "min"))),
                    PythonArgumentTrace.attribute(
                            "maximum_version",
                            new ProtocolFactory<>(),
                            new ProtocolContext(Map.of("bound", "max"))));

    private static final IDetectionRule<Tree> SSL_CONTEXT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("ssl.SSLContext")
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("TLS"))
                    .withOptionalNamedMethodParameter("protocol", ANY)
                    .shouldBeDetectedAs(new ProtocolFactory<>())
                    .buildForContext(new ProtocolContext(ProtocolContext.Kind.TLS))
                    .withDependingDetectionRules(BOUNDS);

    private static final IDetectionRule<Tree> DEFAULT_CONTEXT =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes("ssl")
                    .forMethods("create_default_context")
                    .shouldBeDetectedAs(new ValueActionFactory<>("TLS"))
                    .withAnyParameters()
                    .buildForContext(new ProtocolContext(ProtocolContext.Kind.TLS))
                    .withDependingDetectionRules(BOUNDS);

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(SSL_CONTEXT, DEFAULT_CONTEXT);
    }
}
