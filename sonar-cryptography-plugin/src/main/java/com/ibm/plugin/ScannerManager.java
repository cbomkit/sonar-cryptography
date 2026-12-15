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
package com.ibm.plugin;

import com.ibm.engine.callstack.CallContextStats;
import com.ibm.mapper.model.INode;
import com.ibm.output.IOutputFile;
import com.ibm.output.IOutputFileFactory;
import com.ibm.output.statistics.IStatistics;
import com.ibm.output.statistics.ScanStatistics;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class ScannerManager {
    private final IOutputFileFactory outputFileFactory;
    private final List<ScannerRegistration> scanners;

    public ScannerManager(@Nullable IOutputFileFactory outputFileFactory) {
        this(
                outputFileFactory,
                LanguageRegistration.availableScanners(GeneratedLanguageModules.MODULES));
    }

    ScannerManager(
            @Nullable IOutputFileFactory outputFileFactory,
            @Nonnull List<ScannerRegistration> scanners) {
        this.outputFileFactory = outputFileFactory;
        this.scanners = List.copyOf(scanners);
    }

    @Nonnull
    public IOutputFile getOutputFile() {
        return Optional.ofNullable(this.outputFileFactory)
                .orElse(IOutputFileFactory.DEFAULT)
                .createOutputFormat(getAggregatedNodes());
    }

    @Nonnull
    public IStatistics getStatistics() {
        return new ScanStatistics(
                () -> getAggregatedNodes().size(), // numberOfDetectedAssetsSupplier
                () ->
                        getAggregatedNodes().stream() // numberOfAssetsPerTypeSupplier
                                .collect(
                                        Collectors.groupingBy(
                                                INode::getKind, Collectors.counting())));
    }

    public boolean hasResults() {
        return !this.getAggregatedNodes().isEmpty();
    }

    @Nonnull
    private List<INode> getAggregatedNodes() {
        // Collect the current scan's findings from every available scanner.
        List<INode> nodes = new ArrayList<>();
        for (ScannerRegistration scanner : scanners) {
            nodes.addAll(scanner.findings().get());
        }
        return nodes;
    }

    /**
     * Snapshot of the heap populations whose relative size attributes the post-detach scan-floor
     * growth: retained CBOM nodes vs. detached call-stack records (see the H1 attribution in {@code
     * docs/PERFORMANCE_TESTING.md}). Only scanners that expose heap statistics contribute.
     */
    @Nonnull
    public HeapAttributionSummary heapAttribution() {
        // Count retained findings alongside call stacks for scanners that report heap statistics.
        int detectedNodes = 0;
        int detachedCalls = 0;
        int totalCalls = 0;
        int callStackBuckets = 0;
        for (ScannerRegistration scanner : scanners) {
            Optional<CallContextStats> snapshot = scanner.heapStats().get();
            if (snapshot.isPresent()) {
                CallContextStats stats = snapshot.get();
                detectedNodes += scanner.findings().get().size();
                detachedCalls += stats.detached();
                totalCalls += stats.total();
                callStackBuckets += stats.buckets();
            }
        }
        return new HeapAttributionSummary(
                detectedNodes, detachedCalls, totalCalls, callStackBuckets);
    }

    public void reset() {
        scanners.forEach(scanner -> scanner.clearScanState().run());
    }
}
