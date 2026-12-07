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
package com.ibm.plugin;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.sonar.api.Plugin;
import org.sonar.api.SonarProduct;
import org.sonar.api.SonarRuntime;

public class CryptographyPlugin implements Plugin {

    @SuppressWarnings({"java:S1874"})
    private static final Logger LOGGER = LoggerFactory.getLogger(CryptographyPlugin.class);

    @Override
    public void define(Context context) {
        SonarRuntime runtime = context.getRuntime();
        SonarProduct product = runtime.getProduct();

        LOGGER.info("Sonar Cryptography initialized in context (" + product + ")");

        // Rule definitions run on the server, where both required analyzers are installed.
        context.addExtensions(Configuration.getPropertyDefinitions());
        context.addExtensions(
                JavaScannerRuleDefinition.class,
                PythonScannerRuleDefinition.class,
                GoScannerRuleDefinition.class,
                CSharpScannerRuleDefinition.class);

        // The scanner downloads analyzers according to the project's detected languages.
        if (ScannerAnalyzers.JAVA_AVAILABLE) {
            context.addExtensions(JavaCheckRegistrar.class, JavaDetachedIssueSensor.class);
        }
        if (ScannerAnalyzers.PYTHON_AVAILABLE) {
            context.addExtension(PythonCheckRegistrar.class);
        }

        // The Go and C# sensors bring their own parsers.
        context.addExtensions(CryptoGoSensor.class, CryptoCSharpSensor.class, OutputFileJob.class);
    }
}
