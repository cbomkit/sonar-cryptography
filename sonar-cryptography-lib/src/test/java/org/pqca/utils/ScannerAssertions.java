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
package org.pqca.utils;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import java.util.List;
import org.pqca.scanning.ScannerService;
import org.pqca.scanning.SourceModule;
import org.slf4j.LoggerFactory;

public final class ScannerAssertions {
    private ScannerAssertions() {}

    public static void assertStopsAfterCollectorFailure(
            ScannerService scanner, List<SourceModule> modules) {
        // A failed collector ignores subsequent findings. Observe module starts independently.
        assertThat(modules).hasSize(2);
        var logger = (Logger) LoggerFactory.getLogger(ScannerService.class);
        var events = new ListAppender<ILoggingEvent>();
        events.start();
        logger.addAppender(events);

        // Each analyzer must return the original failure to the caller.
        try {
            var failure = new IllegalStateException("collector closed");
            assertThatThrownBy(() ->
                            scanner.scan(
                                    modules,
                                    nodes -> {
                                        throw failure;
                                    }))
                    .isSameAs(failure);
        } finally {
            logger.detachAppender(events);
            events.stop();
        }

        // Only the first module should have started.
        assertThat(events.list)
                .extracting(ILoggingEvent::getFormattedMessage)
                .filteredOn(message -> message.startsWith("Scanning "))
                .singleElement()
                .asString()
                .endsWith("(1/2)");
    }
}
