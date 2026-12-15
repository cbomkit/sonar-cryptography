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
package com.ibm.output.cyclondx;

import com.ibm.mapper.model.INode;
import com.ibm.output.IOutputFileFactory;
import java.nio.file.Path;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class CBOMOutputFileFactory implements IOutputFileFactory {
    @Nullable private final Path projectDirectory;
    private final boolean behaviorsEnabled;

    public CBOMOutputFileFactory() {
        this(false);
    }

    public CBOMOutputFileFactory(boolean behaviorsEnabled) {
        this(null, behaviorsEnabled);
    }

    /** Use the same project root for every report produced during an analysis. */
    public CBOMOutputFileFactory(@Nullable Path projectDirectory, boolean behaviorsEnabled) {
        this.projectDirectory = projectDirectory;
        this.behaviorsEnabled = behaviorsEnabled;
    }

    @Nonnull
    @Override
    public CBOMOutputFile createOutputFormat(@Nonnull List<INode> nodes) {
        CBOMOutputFile outputFile = new CBOMOutputFile(projectDirectory, behaviorsEnabled);
        outputFile.add(nodes);

        return outputFile;
    }
}
