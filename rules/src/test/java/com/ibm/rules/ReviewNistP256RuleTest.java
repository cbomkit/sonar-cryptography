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
package com.ibm.rules;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.EllipticCurveAlgorithm;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.curves.Secp256r1;
import com.ibm.rules.issue.Issue;
import java.util.List;
import org.junit.jupiter.api.Test;

class ReviewNistP256RuleTest extends TestBase {

    private final ReviewNistP256Rule<IMockTree> rule = new ReviewNistP256Rule<>();
    private final IMockTree tree = new MockTree();

    @Test
    void reportsOneIssueForRepeatedAppearancesInTheSameFinding() {
        // A finding can expose the same curve as a node and as an algorithm property.
        var curve = new Secp256r1(detectionLocation).deepCopy();
        var algorithm = new EllipticCurveAlgorithm(curve);

        assertThat(rule.report(tree, List.of(curve, algorithm)))
                .containsExactly(
                        new Issue<>(
                                tree, "Review this use of NIST P-256 for post-quantum migration."));
    }

    @Test
    void reportsOnlyResolvedP256Curves() {
        assertThat(
                        rule.report(
                                tree,
                                List.of(
                                        new EllipticCurve("secp256k1", detectionLocation),
                                        new EllipticCurve("P-384", detectionLocation),
                                        new EllipticCurve("brainpoolP256r1", detectionLocation),
                                        new KeyLength(256, detectionLocation))))
                .isEmpty();
    }
}
