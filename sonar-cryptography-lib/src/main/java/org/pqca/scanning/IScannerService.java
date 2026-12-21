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
package org.pqca.scanning;

import com.ibm.mapper.model.INode;
import jakarta.annotation.Nonnull;
import java.io.IOException;
import java.util.List;
import java.util.function.Consumer;
import org.pqca.errors.ClientDisconnected;

/**
 * Scans selected paths under the scanner's project directory. Each path must be absolute, belong to
 * its module and appear only once. Evidence uses {@code /} separators relative to the project
 * directory, including any module prefix. Paths are normalized without resolving symbolic links.
 */
public interface IScannerService extends Consumer<List<INode>> {

    /** Scans the modules and returns the CBOM of every finding this scanner has made. */
    @Nonnull
    ScanResultDTO scan(@Nonnull List<SourceModule> modules) throws IOException, ClientDisconnected;

    /**
     * Scans the modules and passes the nodes of each finding to {@code collector}, not to this
     * scanner's CBOM.
     *
     * <p>Scanners for different languages can share one collector, e.g. {@code
     * CBOMOutputFile::add}, so that one CBOM lists each asset once with its occurrences in every
     * language. The collector is called on the scanning thread, one finding at a time. Scans that
     * run at the same time call a shared collector concurrently. A runtime exception from the
     * collector stops further deliveries and is rethrown after analyzer cleanup.
     *
     * @return the scan's timing and source counts, without a CBOM
     */
    @Nonnull
    ScanResultDTO scan(
            @Nonnull List<SourceModule> modules, @Nonnull Consumer<List<INode>> collector)
            throws IOException, ClientDisconnected;
}
