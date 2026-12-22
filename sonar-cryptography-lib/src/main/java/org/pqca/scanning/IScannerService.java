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
 * Scans selected paths under the scanner's project directory. Each path must be absolute. Each
 * module directory must lie in the project directory and appear once, and each file must lie in its
 * module and appear once across the scan. Evidence uses {@code /} separators relative to the
 * project directory, including any module prefix. Paths are normalized without resolving symbolic
 * links.
 *
 * <p>Both scan methods read and check every selected file before the analyzer starts, so a failed
 * selection delivers no findings.
 */
public interface IScannerService extends Consumer<List<INode>> {

    /**
     * Scans the modules and returns the CBOM of every finding this scanner has made.
     *
     * @throws IllegalArgumentException for a relative path, a module outside the project directory
     *     or listed twice, a file outside its module or listed twice, or an unsupported name
     * @throws IOException if a selected file is not a regular file, or a source cannot be read
     * @throws ClientDisconnected if the progress dispatcher's client has disconnected
     */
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
     * collector stops further deliveries. The analyzer stops before its next module, cleans up and
     * the scan rethrows the exception.
     *
     * @return the scan's timing and source counts, without a CBOM
     * @throws IllegalArgumentException for a relative path, a module outside the project directory
     *     or listed twice, a file outside its module or listed twice, or an unsupported name
     * @throws IOException if a selected file is not a regular file, or a source cannot be read
     * @throws ClientDisconnected if the progress dispatcher's client has disconnected
     */
    @Nonnull
    ScanResultDTO scan(
            @Nonnull List<SourceModule> modules, @Nonnull Consumer<List<INode>> collector)
            throws IOException, ClientDisconnected;
}
