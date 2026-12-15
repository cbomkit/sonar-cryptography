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
package com.ibm.plugin.rules;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

import com.ibm.plugin.CSharpScannerRuleDefinition;
import com.ibm.plugin.CryptoCSharpSensor;
import com.ibm.rules.ReviewNistP256Rule;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import com.sonarsource.scanner.engine.sensor.test.fixtures.TestInputFileBuilder;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.rule.RuleKey;

class CSharpReviewNistP256RuleTest {

    @Test
    void reportsNamedCurvesAndAliases() throws IOException {
        // Load the fixture into the scanner context.
        var fixture = Path.of("src/test/files/rules/ReviewNistP256TestFile.cs");
        var context = SensorContextTester.create(Path.of(".").toAbsolutePath().normalize());
        var inputFile =
                TestInputFileBuilder.create("test", fixture.toString())
                        .setContents(Files.readString(fixture))
                        .setLanguage("cs")
                        .setType(InputFile.Type.MAIN)
                        .build();
        context.fileSystem().add(inputFile);

        // Run the same sensor that publishes the rule findings in SonarQube.
        CryptoCSharpSensor.execute(context, List.of(new CSharpReviewNistP256Rule()), null);

        // Assert the registered key and the exact set of source lines with findings.
        var ruleKey =
                RuleKey.of(CSharpScannerRuleDefinition.REPOSITORY_KEY, ReviewNistP256Rule.KEY);
        var message = "Review this use of NIST P-256 for post-quantum migration.";
        assertThat(context.allIssues())
                .extracting(
                        issue -> issue.primaryLocation().textRange().start().line(),
                        issue -> issue.ruleKey(),
                        issue -> issue.primaryLocation().message())
                .containsExactlyInAnyOrder(
                        tuple(7, ruleKey, message),
                        tuple(8, ruleKey, message),
                        tuple(9, ruleKey, message),
                        tuple(10, ruleKey, message));
    }
}
