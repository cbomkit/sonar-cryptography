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
package com.ibm.plugin.languages.csharp;

import com.ibm.plugin.CSharpAggregator;
import com.ibm.plugin.CryptoCSharpSensor;
import com.ibm.plugin.languages.ProfileCheckCbom;
import com.ibm.plugin.rules.CSharpInventoryRule;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** The plugin's CBOM for the C# fixture, from the plugin's C# sensor and the inventory rule. */
class CSharpProfileCheckCbomTest {

    @BeforeEach
    @AfterEach
    void reset() {
        CSharpAggregator.reset();
    }

    @Test
    void writesThePluginCbom() throws Exception {
        // The plugin parses C# itself: its sensor runs the inventory check on every main file.
        SensorContextTester context =
                SensorContextTester.create(ProfileCheckCbom.FIXTURES.resolve("csharp"));
        context.fileSystem()
                .add(ProfileCheckCbom.inputFile("csharp", "ProfileCheckFixture.cs", "cs"));
        CryptoCSharpSensor.execute(context, List.of(new CSharpInventoryRule()), null);

        ProfileCheckCbom.write("csharp", "TLSv1.3", "AES", "SHA-256");
    }
}
