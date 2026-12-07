/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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

import jakarta.annotation.Nonnull;
import java.util.List;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.pqca.scanning.CBOM;

public final class AssertableCBOM {
    private final CBOM cbom;

    public AssertableCBOM(@Nonnull CBOM cbom) {
        this.cbom = cbom;
    }

    public boolean hasDetectionWithNameAt(
            @Nonnull String name, @Nonnull String location, @Nonnull Integer line) {
        for (Component component : this.cbom.cycloneDXbom().getComponents()) {
            // Some generated assets append an identifier to the component name.
            if (!component.getName().contains(name)) {
                continue;
            }

            // Require both the file and line to match the same occurrence.
            final List<Occurrence> occurrences = component.getEvidence().getOccurrences();
            assertThat(occurrences).isNotEmpty();
            if (occurrences.stream()
                    .anyMatch(occurrence ->
                            location.equals(occurrence.getLocation())
                                    && line.equals(occurrence.getLine()))) {
                return true;
            }
        }
        return false;
    }

    public void hasNumberOfDetections(int number) {
        assertThat(this.cbom.getNumberOfFindings()).isEqualTo(number);
    }
}
