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
package com.ibm.plugin;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

import com.ibm.engine.callstack.CallContextStats;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.IOutputFileFactory;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

class ScannerManagerTest {

    @Test
    void reportsZeroPopulationsWithoutScanners() {
        ScannerManager manager = new ScannerManager(null, List.of());
        assertThat(manager.heapAttribution()).isEqualTo(new HeapAttributionSummary(0, 0, 0, 0));
        assertThat(manager.hasResults()).isFalse();
    }

    @Test
    void combinesFindingsAndCountsHeapStatisticsFromScannersThatReportThem() {
        // Give each scanner findings, with two scanners contributing heap statistics.
        DetectionLocation location =
                new DetectionLocation("Test.java", 1, 0, List.of("aes"), () -> "test");
        INode first = new AES(128, location);
        INode second = new AES(192, location);
        INode third = new AES(256, location);
        List<ScannerRegistration> scanners =
                List.of(
                        scanner(first, Optional.of(new CallContextStats(1, 2, 3, 2))),
                        scanner(second, Optional.of(new CallContextStats(2, 3, 5, 4))),
                        scanner(third, Optional.empty()));
        IOutputFileFactory output = mock(IOutputFileFactory.class);
        ScannerManager manager = new ScannerManager(output, scanners);

        // All findings reach the output factory, while heap attribution omits the third scanner.
        manager.getOutputFile();
        verify(output).createOutputFormat(List.of(first, second, third));
        assertThat(manager.heapAttribution()).isEqualTo(new HeapAttributionSummary(2, 5, 8, 6));

        // Clear all findings between scans.
        manager.reset();
        assertThat(manager.hasResults()).isFalse();
    }

    @Nonnull
    private static ScannerRegistration scanner(
            @Nonnull INode finding, @Nonnull Optional<CallContextStats> stats) {
        List<INode> findings = new ArrayList<>(List.of(finding));
        return new ScannerRegistration(
                List.of(), () -> findings, findings::clear, () -> stats, () -> {});
    }
}
