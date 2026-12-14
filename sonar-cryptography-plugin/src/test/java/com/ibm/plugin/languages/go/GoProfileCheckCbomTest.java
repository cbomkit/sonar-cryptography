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
package com.ibm.plugin.languages.go;

import com.ibm.plugin.CryptoGoSensor;
import com.ibm.plugin.GoAggregator;
import com.ibm.plugin.GoScannerRuleDefinition;
import com.ibm.plugin.languages.ProfileCheckCbom;
import com.ibm.plugin.rules.GoInventoryRule;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sonar.api.rule.RuleKey;
import org.sonar.go.converter.GoConverter;
import org.sonar.go.converter.GoServerProcess;
import org.sonar.go.plugin.GoChecks;
import org.sonar.plugins.go.api.checks.GoCheck;

/** The plugin's CBOM for the Go fixture, from the plugin's Go sensor and the inventory rule. */
class GoProfileCheckCbomTest {

    @TempDir Path workDirectory;

    @BeforeEach
    @AfterEach
    void reset() {
        GoAggregator.reset();
    }

    @Test
    void writesThePluginCbom() throws Exception {
        // Run the plugin's package analysis on the fixture with the native Go converter.
        Path module = ProfileCheckCbom.FIXTURES.resolve("go");
        SensorContextTester context = SensorContextTester.create(module);
        context.fileSystem().add(ProfileCheckCbom.inputFile("go", "fixture.go", "go"));
        try (GoServerProcess process = new GoServerProcess(workDirectory.toFile())) {
            process.start();
            GoConverter converter = new GoConverter(workDirectory.toFile(), process);
            converter.setModuleBaseDir(module.toAbsolutePath().toString());
            CryptoGoSensor.execute(context, converter, new InventoryChecks());
        }
        Files.deleteIfExists(module.resolve("go.sum"));

        ProfileCheckCbom.write("go", "TLSv1.3", "AES-GCM", "SHA-256");
    }

    /** The inventory check, as the quality profile activates it. */
    private static final class InventoryChecks extends GoChecks {
        private static final RuleKey INVENTORY =
                RuleKey.of(GoScannerRuleDefinition.REPOSITORY_KEY, "Inventory");
        private final List<GoCheck> checks = List.of(new GoInventoryRule());

        private InventoryChecks() {
            super(null);
        }

        @Override
        public List<GoCheck> all() {
            return checks;
        }

        @Override
        public RuleKey ruleKey(GoCheck check) {
            return INVENTORY;
        }
    }
}
