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
package com.ibm.plugin.rules.detection;

import com.ibm.engine.rule.DetectionRuleSet;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.RuleSets;
import com.ibm.plugin.rules.detection.auth.AuthDetectionRules;
import com.ibm.plugin.rules.detection.bc.BouncyCastleDetectionRules;
import com.ibm.plugin.rules.detection.dcm4che.Dcm4cheConnectionTls;
import com.ibm.plugin.rules.detection.dcm4che.Dcm4cheDicom;
import com.ibm.plugin.rules.detection.jca.JcaDetectionRules;
import com.ibm.plugin.rules.detection.nimbus.NimbusJws;
import com.ibm.plugin.rules.detection.nimbus.NimbusSignatureProvider;
import com.ibm.plugin.rules.detection.random.SecureRandomGetInstance;
import com.ibm.plugin.rules.detection.ssl.SSLDetectionRules;
import java.util.List;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import org.sonar.plugins.java.api.tree.Tree;

public final class JavaDetectionRules extends DetectionRuleSet<Tree> {

    @Nonnull
    @Override
    protected List<IDetectionRule<Tree>> buildRules() {
        return Stream.of(
                        RuleSets.rulesOf(JcaDetectionRules.class).stream(),
                        RuleSets.rulesOf(BouncyCastleDetectionRules.class).stream(),
                        RuleSets.rulesOf(SSLDetectionRules.class).stream(),
                        RuleSets.rulesOf(Dcm4cheConnectionTls.class).stream(),
                        RuleSets.rulesOf(Dcm4cheDicom.class).stream(),
                        RuleSets.rulesOf(AuthDetectionRules.class).stream(),
                        RuleSets.rulesOf(NimbusJws.class).stream(),
                        RuleSets.rulesOf(NimbusSignatureProvider.class).stream(),
                        RuleSets.rulesOf(SecureRandomGetInstance.class).stream())
                .flatMap(i -> i)
                .toList();
    }
}
