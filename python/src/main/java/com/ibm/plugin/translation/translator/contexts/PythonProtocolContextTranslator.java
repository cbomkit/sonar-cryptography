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

import com.ibm.engine.language.python.PythonCallFactory;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.mapper.ssl.SSLVersionMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/** Map TLS to its versioned model; keep DICOM and legacy SSL as distinct protocols. */
public final class PythonProtocolContextTranslator implements IContextTranslation<Tree> {

    @Nonnull
    @Override
    public Optional<INode> translate(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (value instanceof ValueAction<Tree> valueAction) {
            return Optional.of(new Protocol(valueAction.asString(), detectionLocation));
        }
        if (value instanceof PythonCallFactory.Call context) {
            // The rule already matched a context constructor or a default-context factory.
            String name = protocol(context);
            if (name.startsWith("SSL")) {
                return Optional.of(new Protocol(name, detectionLocation));
            }
            return Optional.of(
                    new SSLVersionMapper()
                            .parse(name, detectionLocation)
                            .map(TLS::new)
                            .orElseGet(() -> new TLS(detectionLocation)));
        }
        return Optional.empty();
    }

    /** A lower bound alone allows newer versions. Only equal, known bounds pin a version. */
    @Nonnull
    private static String protocol(@Nonnull PythonCallFactory.Call context) {
        if ("ssl.SSLContext".equals(context.callee())) {
            Optional<String> fixed =
                    context.argument("protocol", 0).flatMap(name -> version(name, "ssl.PROTOCOL_"));
            if (fixed.isPresent()) {
                return fixed.get();
            }
        }
        String minimum = context.attributes().get("minimum_version");
        return minimum != null && minimum.equals(context.attributes().get("maximum_version"))
                ? version(minimum, "ssl.TLSVersion.").orElse("TLS")
                : "TLS";
    }

    @Nonnull
    private static Optional<String> version(@Nonnull String name, @Nonnull String prefix) {
        if (!name.startsWith(prefix)) {
            return Optional.empty();
        }
        String member = name.substring(prefix.length());
        return switch (member) {
            case "TLSv1", "TLSv1_1", "TLSv1_2", "TLSv1_3", "SSLv2", "SSLv3" ->
                    Optional.of(member.replace('_', '.'));
            default -> Optional.empty();
        };
    }
}
