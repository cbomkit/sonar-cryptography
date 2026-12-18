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
package com.ibm.plugin.translation.translator.contexts;

import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.engine.model.context.ProtocolContext;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.mapper.ssl.SSLVersionMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/** Map TLS to its versioned model; keep DICOM and legacy SSL as distinct protocols. */
public final class PythonProtocolContextTranslator implements IContextTranslation<Tree> {

    // TLS 1.3 is selectable through TLSVersion, not a PROTOCOL_TLSv1_3 constant.
    private static final Map<String, String> FIXED_PROTOCOLS =
            Map.of(
                    "ssl.PROTOCOL_SSLv2", "SSLv2",
                    "ssl.PROTOCOL_SSLv3", "SSLv3",
                    "ssl.PROTOCOL_TLSv1", "TLSv1",
                    "ssl.PROTOCOL_TLSv1_1", "TLSv1.1",
                    "ssl.PROTOCOL_TLSv1_2", "TLSv1.2");
    private static final Map<String, String> VERSIONS =
            Map.of(
                    "ssl.TLSVersion.SSLv3", "SSLv3",
                    "ssl.TLSVersion.TLSv1", "TLSv1",
                    "ssl.TLSVersion.TLSv1_1", "TLSv1.1",
                    "ssl.TLSVersion.TLSv1_2", "TLSv1.2",
                    "ssl.TLSVersion.TLSv1_3", "TLSv1.3");

    private final DetectionStore<?, Tree, ?, ?> store;

    public PythonProtocolContextTranslator(@Nonnull DetectionStore<?, Tree, ?, ?> store) {
        this.store = store;
    }

    @Nonnull
    @Override
    public Optional<INode> translate(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext context,
            @Nonnull DetectionLocation location) {
        if (!(value instanceof ValueAction<Tree> action)
                || !(context instanceof ProtocolContext protocol)) {
            return Optional.empty();
        }
        if (protocol.kind() != ProtocolContext.Kind.TLS) {
            return Optional.of(new Protocol(action.asString(), location));
        }
        String name = transport();
        if (name.startsWith("SSL")) {
            return Optional.of(new Protocol(name, location));
        }
        return Optional.of(
                new SSLVersionMapper()
                        .parse(name, location)
                        .map(TLS::new)
                        .orElseGet(() -> new TLS(location)));
    }

    /** A lower bound alone allows newer versions. Only equal, known bounds pin a version. */
    @Nonnull
    private String transport() {
        Optional<String> fixed =
                store.getDetectionValues().stream()
                        .filter(com.ibm.engine.model.Protocol.class::isInstance)
                        .map(IValue::asString)
                        .findFirst()
                        .map(FIXED_PROTOCOLS::get);
        if (fixed.isPresent()) {
            return fixed.get();
        }
        Optional<String> minimum = bound("min");
        return minimum.equals(bound("max")) ? minimum.orElse("TLS") : "TLS";
    }

    @Nonnull
    private Optional<String> bound(@Nonnull String bound) {
        return store.getChildrenForMethod().stream()
                .filter(child ->
                        bound.equals(child.getDetectionValueContext().get("bound").orElse(null)))
                .flatMap(child -> child.getDetectionValues().stream())
                .map(IValue::asString)
                .findFirst()
                .map(VERSIONS::get);
    }
}
