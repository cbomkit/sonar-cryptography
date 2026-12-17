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
import com.ibm.mapper.model.KeyWrap;
import com.ibm.output.cyclondx.builder.AlgorithmComponentBuilder;
import com.ibm.output.cyclondx.builder.IAlgorithmComponentBuilder;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.evidence.Occurrence;

/** Adds registry identifiers alongside the original free-text curve and algorithm name. */
final class AlgorithmComponentBuilder17 implements IAlgorithmComponentBuilder {
    @Nonnull private IAlgorithmComponentBuilder delegate = AlgorithmComponentBuilder.create();
    @Nullable private Algorithm algorithm;
    private boolean keyWrap;

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder algorithm(@Nullable INode node) {
        delegate = delegate.algorithm(node);
        algorithm = node instanceof Algorithm value ? value : null;
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder primitive(@Nullable INode node) {
        delegate = delegate.primitive(node);
        if (node != null) {
            keyWrap = node.is(KeyWrap.class);
        }
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder parameterSetIdentifier(@Nullable INode node) {
        delegate = delegate.parameterSetIdentifier(node);
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder mode(@Nullable INode node) {
        delegate = delegate.mode(node);
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder padding(@Nullable INode node) {
        delegate = delegate.padding(node);
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder curve(@Nullable INode node) {
        delegate = delegate.curve(node);
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder cryptoFunctions(@Nullable INode... nodes) {
        delegate = delegate.cryptoFunctions(nodes);
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder oid(@Nullable INode node) {
        delegate = delegate.oid(node);
        return this;
    }

    @Nonnull
    @Override
    public IAlgorithmComponentBuilder occurrences(@Nullable Occurrence... occurrences) {
        delegate = delegate.occurrences(occurrences);
        return this;
    }

    @Nonnull
    @Override
    public Component build() {
        final Component component = delegate.build();
        final AlgorithmProperties properties =
                component.getCryptoProperties().getAlgorithmProperties();
        if (keyWrap) {
            properties.setPrimitive(Primitive.KEY_WRAP);
        }
        final String curve = CryptographyRegistry.curve(properties.getCurve());
        properties.setEllipticCurve(curve);
        // Family resolution depends on the final padding and functions, not just the name.
        if (algorithm != null) {
            properties.setAlgorithmFamily(
                    CryptographyRegistry.family(
                            algorithm,
                            curve,
                            properties.getPadding(),
                            properties.getCryptoFunctions()));
        }
        return component;
    }
}
