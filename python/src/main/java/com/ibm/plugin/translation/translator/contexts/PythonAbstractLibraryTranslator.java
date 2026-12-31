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

import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.DetectionContext;
import com.ibm.mapper.IContextTranslation;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.sonar.plugins.python.api.tree.Tree;

/** Dispatch by the library or platform declared by the detecting rule set. */
public abstract class PythonAbstractLibraryTranslator implements IContextTranslation<Tree> {

    @Nonnull
    @Override
    public final Optional<INode> translate(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation) {
        return switch (detectionLocation.libraryIfAny().orElse("")) {
            case "python" -> translateStandardLibrary(value, detectionContext, detectionLocation);
            case "cryptography" -> translatePyca(value, detectionContext, detectionLocation);
            case "pycryptodome" ->
                    translatePyCryptodome(value, detectionContext, detectionLocation);
            default -> Optional.empty();
        };
    }

    @Nonnull
    protected abstract Optional<INode> translateStandardLibrary(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation);

    @Nonnull
    protected abstract Optional<INode> translatePyca(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation);

    @Nonnull
    protected abstract Optional<INode> translatePyCryptodome(
            @Nonnull IValue<Tree> value,
            @Nonnull DetectionContext detectionContext,
            @Nonnull DetectionLocation detectionLocation);
}
