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
package com.ibm.plugin.languages.cpp;

import com.ibm.plugin.CxxAggregator;
import com.ibm.plugin.languages.ProfileCheckCbom;
import com.ibm.plugin.rules.CxxInventoryRule;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.sonar.cxx.CxxAstScanner;

/** The plugin's CBOM for the C fixture, from the sonar-cxx scanner and the inventory rule. */
class CxxProfileCheckCbomTest {

    @BeforeEach
    @AfterEach
    void reset() {
        CxxAggregator.reset();
    }

    @Test
    void writesThePluginCbom() throws Exception {
        // sonar-cxx runs the registered check on the parsed file, as its squid sensor does.
        CxxAstScanner.scanSingleInputFile(
                ProfileCheckCbom.inputFile("cpp", "profile_check_fixture.c", "c"),
                new CxxInventoryRule());

        ProfileCheckCbom.write("cpp", "SHA-256");
    }
}
