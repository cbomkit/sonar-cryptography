/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2024 PQCA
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
package com.ibm.plugin.rules.detection.gocrypto;

import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.model.factory.CipherSuiteFactory;
import com.ibm.engine.model.factory.ProtocolFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibraryVersions;
import java.util.List;
import javax.annotation.Nonnull;
import org.sonar.plugins.go.api.Tree;

/** Report TLS settings once at each configured {@code tls.Config} literal. */
@LibraryVersions(library = "go", platform = true, note = "every release")
public final class GoCryptoTLS extends DetectionRuleSet<Tree> {

    // Keep the operation and its location under the config. Only the config produces a TLS asset.
    private static IDetectionRule<Tree> connection(
            String name, String firstParameter, String... otherParameters) {
        var call =
                new DetectionRuleBuilder<Tree>()
                        .createDetectionRule()
                        .forObjectTypes("crypto/tls")
                        .forMethods(name)
                        .shouldBeDetectedAs(new ValueActionFactory<>(name))
                        .withMethodParameter(firstParameter);
        for (String type : otherParameters) {
            call = call.withMethodParameter(type);
        }
        return call.withMethodParameter("*tls.Config")
                .asReceiver()
                .buildForContext(new ProtocolContext(ProtocolContext.Kind.TLS))
                .withoutDependingDetectionRules();
    }

    private static final IDetectionRule<Tree> CONFIG =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectTypes("crypto/tls.Config")
                    .forConstructor()
                    .shouldBeDetectedAs(new ValueActionFactory<>("TLS"))
                    .withMethodParameter("CipherSuites")
                    .shouldBeDetectedAs(new CipherSuiteFactory<>())
                    .asChildOfParameterWithId(-1)
                    .withMethodParameter("MinVersion")
                    .shouldBeDetectedAs(new ProtocolFactory<>())
                    .asChildOfParameterWithId(-1)
                    .withMethodParameter("MaxVersion")
                    .shouldBeDetectedAs(new ProtocolFactory<>())
                    .asChildOfParameterWithId(-1)
                    .buildForContext(new ProtocolContext(ProtocolContext.Kind.TLS))
                    .withDependingDetectionRules(
                            List.of(
                                    connection("Dial", "string", "string"),
                                    connection("DialWithDialer", "*net.Dialer", "string", "string"),
                                    connection("Listen", "string", "string"),
                                    connection("NewListener", "net.Listener"),
                                    connection("Server", "net.Conn"),
                                    connection("Client", "net.Conn")));

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return List.of(CONFIG);
    }
}
