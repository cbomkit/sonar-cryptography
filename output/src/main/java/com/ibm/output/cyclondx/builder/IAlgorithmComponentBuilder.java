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
package com.ibm.output.cyclondx.builder;

import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Tag;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.output.util.Utils;
import java.util.Map;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.evidence.Occurrence;

public interface IAlgorithmComponentBuilder {
    /** Apply the same child precedence and function order for every schema version. */
    @Nonnull
    default IAlgorithmComponentBuilder from(@Nonnull Algorithm node) {
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        return algorithm(node)
                .mode(children.get(Mode.class))
                .curve(children.get(EllipticCurve.class))
                .parameterSetIdentifier(
                        Utils.oneOf(
                                children.get(KeyLength.class),
                                children.get(DigestSize.class),
                                children.get(ParameterSetIdentifier.class)))
                .padding(Utils.oneOf(children.get(OAEP.class), children.get(Padding.class)))
                .cryptoFunctions(
                        Utils.allExisting(
                                children.get(Decapsulate.class),
                                children.get(Decrypt.class),
                                children.get(Digest.class),
                                children.get(Encapsulate.class),
                                children.get(Encrypt.class),
                                children.get(Generate.class),
                                children.get(KeyDerivation.class),
                                children.get(KeyGeneration.class),
                                children.get(Sign.class),
                                children.get(Tag.class),
                                children.get(Verify.class)))
                .primitive(node)
                .oid(children.get(Oid.class));
    }

    @Nonnull
    IAlgorithmComponentBuilder algorithm(@Nullable INode algorithm);

    @Nonnull
    IAlgorithmComponentBuilder parameterSetIdentifier(@Nullable INode parameterSetIdentifier);

    @Nonnull
    IAlgorithmComponentBuilder mode(@Nullable INode modes);

    @Nonnull
    IAlgorithmComponentBuilder primitive(@Nullable INode primitive);

    @Nonnull
    IAlgorithmComponentBuilder padding(@Nullable INode padding);

    @Nonnull
    IAlgorithmComponentBuilder curve(@Nullable INode curve);

    @Nonnull
    IAlgorithmComponentBuilder cryptoFunctions(@Nullable INode... cryptoFunctions);

    @Nonnull
    IAlgorithmComponentBuilder occurrences(@Nullable Occurrence... occurrences);

    @Nonnull
    IAlgorithmComponentBuilder oid(@Nullable INode oid);

    @Nonnull
    Component build();
}
