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
package com.ibm.plugin.translation.translator.contexts;

import com.ibm.engine.model.Algorithm;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.ParameterIdentifier;
import com.ibm.engine.model.ValueAction;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.mapper.hashlib.HashlibDigestMapper;
import com.ibm.mapper.mapper.pyca.PycaDigestMapper;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.MessageDigest;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.plugin.translation.model.Sha512Truncation;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

public final class PythonDigestContextTranslator extends PythonAbstractLibraryTranslator {

    @Nonnull
    @Override
    protected Optional<INode> translateStandardLibrary(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        // Named constructors supply an action; hashlib.new supplies its name argument.
        if (value instanceof ValueAction<Tree> || value instanceof ParameterIdentifier<Tree>) {
            return new HashlibDigestMapper()
                    .parse(value.asString(), detectionLocation)
                    .map(PythonDigestContextTranslator::withDigest);
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    protected Optional<INode> translatePyca(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        if (value instanceof ValueAction<Tree> || value instanceof Algorithm<Tree>) {
            return namedDigest(value.asString(), detectionLocation);
        }
        return Optional.empty();
    }

    @Nonnull
    @Override
    protected Optional<INode> translatePyCryptodome(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        // The module selects the digest, including when SHA512.new also specifies truncate.
        if (value instanceof ValueAction<Tree>) {
            return namedDigest(value.asString(), detectionLocation);
        }

        // The truncate option selects a variant; SHA-512 itself still has a 512-bit digest.
        if (value instanceof ParameterIdentifier<Tree> option
                && detectionContext.get("preHash").filter("SHA512"::equals).isPresent()) {
            return Sha512Truncation.fromOption(option.asString(), detectionLocation)
                    .map(truncation -> truncation);
        }
        return Optional.empty();
    }

    @Nonnull
    private static Optional<INode> namedDigest(
            @Nonnull String name, @Nonnull DetectionLocation detectionLocation) {
        return new PycaDigestMapper()
                .parse(name, detectionLocation)
                .map(PythonDigestContextTranslator::withDigest);
    }

    @Nonnull
    private static MessageDigest withDigest(@Nonnull MessageDigest hash) {
        hash.put(new Digest(hash.getDetectionContext()));
        return hash;
    }
}
