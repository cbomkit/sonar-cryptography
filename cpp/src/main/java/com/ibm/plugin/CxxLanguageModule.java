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

import com.ibm.engine.callstack.CallContextStats;
import com.ibm.engine.language.ScannerAnalyzers;
import com.ibm.engine.rule.RuleSets;
import com.ibm.mapper.model.INode;
import com.ibm.plugin.rules.detection.CxxDetectionRules;
import java.util.List;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * Registers C and C++ detection. The checks run in the sensor of the sonar-cxx plugin installed on
 * the server, which loads them through {@link CxxCheckRegistrar}.
 */
public final class CxxLanguageModule {

    @Nonnull
    public List<Class<?>> ruleDefinitions() {
        return List.of(CxxScannerRuleDefinition.class);
    }

    public boolean isScannerAvailable() {
        return ScannerAnalyzers.isLoadable(
                "org.sonar.cxx.squidbridge.api.CxxCustomRuleRepository",
                CxxLanguageModule.class.getClassLoader());
    }

    @Nonnull
    public List<Class<?>> scannerExtensions() {
        return List.of(CxxCheckRegistrar.class);
    }

    @Nonnull
    public List<INode> getDetectedNodes() {
        return CxxAggregator.getDetectedNodes();
    }

    public void buildDetectionRules() {
        RuleSets.rulesOf(CxxDetectionRules.class);
    }

    public void reset() {
        CxxAggregator.reset();
    }

    @Nonnull
    public Optional<CallContextStats> callContextStats() {
        return Optional.empty();
    }
}
