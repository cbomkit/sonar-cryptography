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
import java.util.List;
import javax.annotation.Nonnull;

public class CBOMOutputFileFactory implements IOutputFileFactory {
    @Nonnull private final CBOMOptions options;

    public CBOMOutputFileFactory() {
        this(CBOMOptions.DEFAULT);
    }

    /** Use the same options for every report produced during an analysis. */
    public CBOMOutputFileFactory(@Nonnull CBOMOptions options) {
        this.options = options;
    }

    @Nonnull
    public CBOMOptions getOptions() {
        return options;
    }

    @Nonnull
    @Override
    public CBOMOutputFile createOutputFormat(@Nonnull List<INode> nodes) {
        CBOMOutputFile outputFile = new CBOMOutputFile(options);
        outputFile.add(nodes);

        return outputFile;
    }
}
