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
package com.ibm.plugin.rules.detection.pynetdicom;

import static com.ibm.engine.detection.MethodMatcher.ANY;

import com.ibm.engine.language.python.PythonArgumentTrace;
import com.ibm.engine.language.python.PythonLanguageSupport;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import com.ibm.engine.rule.version.LibrarySelections;
import com.ibm.engine.rule.version.LibraryVersions;
import com.ibm.engine.rule.version.Version;
import com.ibm.plugin.rules.detection.ssl.PythonSSLContext;
import java.util.List;
import java.util.Optional;
import java.util.function.Function;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/**
 * Report TLS beneath DICOM only when the server's {@code ssl_context} or the client's {@code
 * tls_args=(context, hostname)} supplies a recognized SSL context. A missing TLS child does not
 * establish that the connection uses plaintext.
 */
@SuppressWarnings("java:S1192")
@LibraryVersions(library = "pynetdicom", note = "ApplicationEntity networking methods")
public final class Pynetdicom extends DetectionRuleSet<Tree> {

    // `from pynetdicom import AE` (the documented alias) and the class it names
    private static final String[] AE_TYPES = {"pynetdicom.AE", "pynetdicom.ae.ApplicationEntity"};
    private static final String DICOM = "DICOM";
    private static final List<IDetectionRule<Tree>> SSL_CONTEXT =
            RuleSets.rulesOf(PythonSSLContext.class);
    private static final Version TLS_SINCE = Version.of("1.2");
    private static final Function<Tree, Optional<Tree>> CLIENT_CONTEXT =
            PythonArgumentTrace.sequenceElement(0, 2);

    @Nonnull
    private static Optional<Tree> clientContext(@Nonnull Tree argument) {
        // associate existed before it could take tls_args.
        if (LibrarySelections.current(PythonLanguageSupport.class)
                .releaseOf("pynetdicom")
                .filter(release -> release.compareTo(TLS_SINCE) < 0)
                .isPresent()) {
            return Optional.empty();
        }
        return CLIENT_CONTEXT.apply(argument);
    }

    // AE.associate(addr, port, contexts, ae_title, max_pdu, ext_neg, bind_address, tls_args,
    // evt_handlers)
    private static final IDetectionRule<Tree> ASSOCIATE =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(AE_TYPES)
                    .forMethods("associate")
                    .shouldBeDetectedAs(new ValueActionFactory<>(DICOM))
                    .withNamedMethodParameter("addr", ANY)
                    .withNamedMethodParameter("port", ANY)
                    .withOptionalNamedMethodParameter("contexts", ANY)
                    .withOptionalNamedMethodParameter("ae_title", ANY)
                    .withOptionalNamedMethodParameter("max_pdu", ANY)
                    .withOptionalNamedMethodParameter("ext_neg", ANY)
                    .withOptionalNamedMethodParameter("bind_address", ANY)
                    .withOptionalNamedMethodParameter("tls_args", ANY)
                    .addDependingDetectionRules(SSL_CONTEXT, Pynetdicom::clientContext)
                    .withOptionalNamedMethodParameter("evt_handlers", ANY)
                    .buildForContext(new ProtocolContext())
                    .withoutDependingDetectionRules();

    // AE.start_server(address, block, ssl_context, evt_handlers, ae_title, contexts)
    private static final IDetectionRule<Tree> START_SERVER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(AE_TYPES)
                    .forMethods("start_server")
                    .shouldBeDetectedAs(new ValueActionFactory<>(DICOM))
                    .withNamedMethodParameter("address", ANY)
                    .withOptionalNamedMethodParameter("block", ANY)
                    .withOptionalNamedMethodParameter("ssl_context", ANY)
                    .addDependingDetectionRules(SSL_CONTEXT)
                    .withOptionalNamedMethodParameter("evt_handlers", ANY)
                    .withOptionalNamedMethodParameter("ae_title", ANY)
                    .withOptionalNamedMethodParameter("contexts", ANY)
                    .buildForContext(new ProtocolContext())
                    .withoutDependingDetectionRules();

    // AE.make_server(address, ae_title, contexts, ssl_context, evt_handlers, server_class)
    private static final IDetectionRule<Tree> MAKE_SERVER =
            new DetectionRuleBuilder<Tree>()
                    .createDetectionRule()
                    .forObjectExactTypes(AE_TYPES)
                    .forMethods("make_server")
                    .shouldBeDetectedAs(new ValueActionFactory<>(DICOM))
                    .withNamedMethodParameter("address", ANY)
                    .withOptionalNamedMethodParameter("ae_title", ANY)
                    .withOptionalNamedMethodParameter("contexts", ANY)
                    .withOptionalNamedMethodParameter("ssl_context", ANY)
                    .addDependingDetectionRules(SSL_CONTEXT)
                    .withOptionalNamedMethodParameter("evt_handlers", ANY)
                    .withOptionalNamedMethodParameter("server_class", ANY)
                    .buildForContext(new ProtocolContext())
                    .withoutDependingDetectionRules();

    @LibraryVersions(library = "pynetdicom", since = "1.2", note = "added start_server")
    static final class StartServer extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(START_SERVER);
        }
    }

    @LibraryVersions(library = "pynetdicom", since = "1.5", note = "added make_server")
    static final class MakeServer extends DetectionRuleSet<Tree> {
        @Nonnull
        @Override
        protected List<IDetectionRule<Tree>> buildRules() {
            return List.of(MAKE_SERVER);
        }
    }

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        Stream.of(ASSOCIATE),
                        RuleSets.rulesOf(StartServer.class).stream(),
                        RuleSets.rulesOf(MakeServer.class).stream())
                .flatMap(stream -> stream)
                .toList();
    }
}
