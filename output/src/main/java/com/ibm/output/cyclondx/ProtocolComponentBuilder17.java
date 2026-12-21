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
package com.ibm.output.cyclondx;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Protocol;
import com.ibm.output.cyclondx.builder.IProtocolComponentBuilder;
import com.ibm.output.cyclondx.builder.ProtocolComponentBuilder;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.function.BiFunction;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.CipherSuite;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.enums.ProtocolType;
import org.cyclonedx.model.component.evidence.Occurrence;

/** Adds the protocol types, typed references and cipher-suite groups introduced in 1.7. */
final class ProtocolComponentBuilder17 implements IProtocolComponentBuilder {
    @Nonnull private IProtocolComponentBuilder delegate;
    @Nonnull private String type = "";

    ProtocolComponentBuilder17(@Nonnull BiFunction<String, Algorithm, String> addAlgorithm) {
        delegate = ProtocolComponentBuilder.create(addAlgorithm);
    }

    @Nonnull
    @Override
    public IProtocolComponentBuilder name(@Nullable Protocol node) {
        delegate = delegate.name(node);
        return this;
    }

    @Nonnull
    @Override
    public IProtocolComponentBuilder type(@Nullable Protocol node) {
        delegate = delegate.type(node);
        type = node == null ? "" : node.getType().toLowerCase(Locale.ROOT);
        return this;
    }

    @Nonnull
    @Override
    public IProtocolComponentBuilder version(@Nullable INode version) {
        delegate = delegate.version(version);
        return this;
    }

    @Nonnull
    @Override
    public IProtocolComponentBuilder cipherSuites(@Nullable INode suites) {
        delegate = delegate.cipherSuites(suites);
        return this;
    }

    @Nonnull
    @Override
    public IProtocolComponentBuilder occurrences(@Nullable Occurrence... occurrences) {
        delegate = delegate.occurrences(occurrences);
        return this;
    }

    @Nonnull
    @Override
    public Component build() {
        final Component component = delegate.build();
        final ProtocolProperties properties =
                component.getCryptoProperties().getProtocolProperties();
        // Some scanners supply the negotiated DTLS version as part of the protocol name.
        switch (type) {
            case "dtls", "dtlsv1.0", "dtlsv1.2", "dtlsv1.3" -> {
                properties.setType(ProtocolType.DTLS);
                if (properties.getVersion() == null && type.startsWith("dtlsv")) {
                    properties.setVersion(type.substring("dtlsv".length()));
                }
            }
            case "quic" -> properties.setType(ProtocolType.QUIC);
            case "eap-aka" -> properties.setType(ProtocolType.EAP_AKA);
            case "eap-aka-prime" -> properties.setType(ProtocolType.EAP_AKA_PRIME);
            case "prins" -> properties.setType(ProtocolType.PRINS);
            case "5g-aka" -> properties.setType(ProtocolType.FIVE_G_AKA);
        }
        return component;
    }

    /** Resolve the references and named groups of all occurrences after merging. */
    static void finish(
            @Nonnull ProtocolProperties protocol,
            @Nonnull RelatedAssets17 assets,
            @Nonnull List<String> groups) {
        if (protocol.getCryptoRefArray() != null) {
            protocol.getCryptoRefArray().forEach(assets::add);
        }
        protocol.setRelatedCryptographicAssets(assets.build());
        if (groups.isEmpty()) {
            return;
        }

        // 1.7 puts groups on each cipher suite. Replace the unnamed placeholder from an
        // earlier read as soon as the scanner reports a real suite.
        final List<CipherSuite> suites =
                protocol.getCipherSuites() == null
                        ? new ArrayList<>()
                        : protocol.getCipherSuites().stream()
                                .filter(suite -> !isGroupsOnly(suite))
                                .collect(Collectors.toCollection(ArrayList::new));
        if (suites.isEmpty()) {
            suites.add(new CipherSuite());
        }
        suites.forEach(suite -> suite.setTlsGroups(groups));
        protocol.setCipherSuites(suites);
    }

    private static boolean isGroupsOnly(@Nonnull CipherSuite suite) {
        return suite.getName() == null
                && suite.getAlgorithms() == null
                && suite.getIdentifiers() == null;
    }
}
