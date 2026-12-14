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
package com.ibm.plugin.languages.java;

import com.ibm.plugin.JavaAggregator;
import com.ibm.plugin.languages.ProfileCheckCbom;
import com.ibm.plugin.rules.JavaInventoryRule;
import com.sonarsource.scanner.engine.sensor.test.fixtures.SensorContextTester;
import java.util.List;
import java.util.Set;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.api.issue.NoSonarFilter;
import org.sonar.api.measures.FileLinesContext;
import org.sonar.java.DefaultJavaResourceLocator;
import org.sonar.java.JavaFrontend;
import org.sonar.java.Measurer;
import org.sonar.java.SonarComponents;
import org.sonar.java.classpath.ClasspathForMain;
import org.sonar.java.classpath.ClasspathForTest;
import org.sonar.java.model.JavaVersionImpl;
import org.sonar.java.telemetry.NoOpTelemetry;
import org.sonar.scanner.plugin.api.impl.config.MapSettings;

/** The plugin's CBOM for the Java fixture, from the Java analyzer and the inventory rule. */
class JavaProfileCheckCbomTest {

    @BeforeEach
    @AfterEach
    void reset() {
        JavaAggregator.reset();
    }

    @Test
    void writesThePluginCbom() throws Exception {
        // Run the Java analyzer the way its sensor does, with the plugin's inventory check.
        InputFile file = ProfileCheckCbom.inputFile("java", "ProfileCheckFixture.java", "java");
        SensorContextTester context =
                SensorContextTester.create(ProfileCheckCbom.FIXTURES.resolve("java"));
        context.setSettings(
                new MapSettings()
                        .setProperty(SonarComponents.SONAR_BATCH_MODE_KEY, true)
                        .setProperty(SonarComponents.SONAR_AUTOSCAN, false));
        context.fileSystem().add(file);
        ClasspathForMain main = new ClasspathForMain(context.config(), context.fileSystem());
        ClasspathForTest test = new ClasspathForTest(context.config(), context.fileSystem());
        SonarComponents components =
                new SonarComponents(
                        inputFile -> new NoFileLines(),
                        context.fileSystem(),
                        main,
                        test,
                        null,
                        null);
        components.setSensorContext(context);
        new JavaFrontend(
                        new JavaVersionImpl(JavaVersionImpl.MAX_SUPPORTED),
                        components,
                        new Measurer(context, new NoNoSonar()),
                        new NoOpTelemetry(),
                        new DefaultJavaResourceLocator(main, test),
                        null,
                        new JavaInventoryRule())
                .scan(List.of(file), List.of(), List.of());

        ProfileCheckCbom.write("java", "TLSv1.3", "AES-GCM", "SHA-256", "EC-secp384r1");
    }

    private static final class NoNoSonar extends NoSonarFilter {
        @Override
        public NoSonarFilter noSonarInFile(@Nonnull InputFile file, @Nonnull Set<Integer> lines) {
            return this;
        }
    }

    private static final class NoFileLines implements FileLinesContext {
        @Override
        public void setIntValue(@Nonnull String metricKey, int line, int value) {
            // measures are not part of the CBOM
        }

        @Override
        public void setStringValue(@Nonnull String metricKey, int line, @Nonnull String value) {
            // measures are not part of the CBOM
        }

        @Override
        public void save() {
            // measures are not part of the CBOM
        }
    }
}
