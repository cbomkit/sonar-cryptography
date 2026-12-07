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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.mock;

import com.ibm.engine.rule.IBundle;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.IOutputFileFactory;
import java.io.File;
import java.lang.reflect.Method;
import java.net.MalformedURLException;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.List;
import javax.annotation.Nonnull;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.sonar.api.Plugin;
import org.sonar.api.SonarEdition;
import org.sonar.api.SonarQubeSide;
import org.sonar.api.SonarRuntime;
import org.sonar.api.internal.PluginContextImpl;
import org.sonar.api.internal.SonarRuntimeImpl;
import org.sonar.api.utils.Version;

/**
 * The scanner and SonarLint load analyzers per detected language, so this plugin may run without
 * sonar-java or sonar-python, or without both on a C#-only project. Reproduces that by hiding the
 * analyzers' packages from the plugin's classloader, then loads every registered extension and runs
 * the CBOM post-job's manager.
 */
class MissingAnalyzerTest {

    /** Loads {@code com.ibm.*} itself (child-first) and refuses the hidden packages. */
    private static final class HidingClassLoader extends URLClassLoader {
        private final List<String> hidden;

        HidingClassLoader(List<String> hidden) {
            super(classpath(), MissingAnalyzerTest.class.getClassLoader());
            this.hidden = hidden;
        }

        @Override
        protected Class<?> loadClass(String name, boolean resolve) throws ClassNotFoundException {
            if (hidden.stream().anyMatch(name::startsWith)) {
                throw new ClassNotFoundException(name);
            }
            if (!name.startsWith("com.ibm.")) {
                return super.loadClass(name, resolve);
            }
            synchronized (getClassLoadingLock(name)) {
                Class<?> loaded = findLoadedClass(name);
                if (loaded == null) {
                    loaded = findClass(name);
                }
                if (resolve) {
                    resolveClass(loaded);
                }
                return loaded;
            }
        }

        private static URL[] classpath() {
            final List<URL> urls = new ArrayList<>();
            for (String entry : System.getProperty("java.class.path").split(File.pathSeparator)) {
                try {
                    urls.add(new File(entry).toURI().toURL());
                } catch (MalformedURLException e) {
                    throw new IllegalStateException(e);
                }
            }
            return urls.toArray(new URL[0]);
        }
    }

    @ParameterizedTest(name = "java={0}, python={1}")
    @CsvSource({"true,false", "false,true", "false,false", "true,true"})
    void registersAvailableAnalyzers(boolean java, boolean python) throws Exception {
        // Reproduce the scanner classpath for the project's detected languages.
        List<String> hidden = new ArrayList<>();
        if (!java) {
            hidden.addAll(List.of("org.sonar.plugins.java.", "org.sonar.java."));
        }
        if (!python) {
            hidden.addAll(List.of("org.sonar.plugins.python.", "org.sonar.python."));
        }

        // Define the plugin exactly as the scanner would with this classloader.
        try (HidingClassLoader loader = new HidingClassLoader(hidden)) {
            final Plugin plugin =
                    (Plugin)
                            loader.loadClass(CryptographyPlugin.class.getName())
                                    .getDeclaredConstructor()
                                    .newInstance();
            final SonarRuntime runtime =
                    SonarRuntimeImpl.forSonarQube(
                            Version.create(13, 4, 3),
                            SonarQubeSide.SCANNER,
                            SonarEdition.COMMUNITY);
            final Plugin.Context context =
                    new PluginContextImpl.Builder().setSonarRuntime(runtime).build();

            plugin.define(context);

            // Check the selected extensions and keep the bundled languages available in all cases.
            List<Class<?>> extensions = new ArrayList<>();
            for (Object extension : context.getExtensions()) {
                if (extension instanceof Class<?> extensionClass) {
                    extensions.add(extensionClass);
                }
            }
            List<String> names = extensions.stream().map(Class::getSimpleName).toList();
            assertThat(names.contains("JavaCheckRegistrar")).isEqualTo(java);
            assertThat(names.contains("JavaDetachedIssueSensor")).isEqualTo(java);
            assertThat(names.contains("PythonCheckRegistrar")).isEqualTo(python);
            assertThat(names)
                    .contains(
                            "JavaScannerRuleDefinition",
                            "PythonScannerRuleDefinition",
                            "GoScannerRuleDefinition",
                            "CSharpScannerRuleDefinition",
                            "CryptoGoSensor",
                            "CryptoCSharpSensor",
                            "OutputFileJob");

            // What the scanner's container does: load each extension and read its annotations.
            for (Class<?> extension : extensions) {
                assertThatCode(() ->
                                Class.forName(extension.getName(), true, loader).getAnnotations())
                        .as("loading %s with hidden packages %s", extension.getSimpleName(), hidden)
                        .doesNotThrowAnyException();
            }

            // Check that each available scanner contributes findings and can clear its state.
            List<String> aggregators = new ArrayList<>(List.of("GoAggregator", "CSharpAggregator"));
            if (java) {
                aggregators.add("JavaAggregator");
            }
            if (python) {
                aggregators.add("PythonAggregator");
            }
            assertScanState(loader, aggregators);
        }
    }

    private static void assertScanState(
            @Nonnull ClassLoader loader, @Nonnull List<String> aggregators)
            throws ReflectiveOperationException {
        // Use the scanner-side classloader to create both the manager and a sample finding.
        Class<?> managerClass = loader.loadClass(ScannerManager.class.getName());
        Object manager =
                managerClass
                        .getConstructor(loader.loadClass(IOutputFileFactory.class.getName()))
                        .newInstance((Object) null);
        Method hasResults = managerClass.getMethod("hasResults");
        Method heapAttribution = managerClass.getMethod("heapAttribution");
        Method reset = managerClass.getMethod("reset");
        Object finding = newFinding(loader);

        // Seed scanners one at a time so an omitted registration cannot be masked by another.
        for (String aggregator : aggregators) {
            loader.loadClass("com.ibm.plugin." + aggregator)
                    .getMethod("addNodes", List.class)
                    .invoke(null, List.of(finding));
            assertThat((Boolean) hasResults.invoke(manager))
                    .as("findings from %s", aggregator)
                    .isTrue();

            Object summary = heapAttribution.invoke(manager);
            assertThat(summary.getClass().getMethod("detectedNodes").invoke(summary))
                    .as("heap attribution from %s", aggregator)
                    .isEqualTo("JavaAggregator".equals(aggregator) ? 1 : 0);

            // The next scan must start without the previous scanner's findings.
            reset.invoke(manager);
            assertThat((Boolean) hasResults.invoke(manager))
                    .as("reset for %s", aggregator)
                    .isFalse();
        }
    }

    @Nonnull
    private static Object newFinding(@Nonnull ClassLoader loader)
            throws ReflectiveOperationException {
        // Construct a detection location with types visible inside the simulated scanner.
        Class<?> locationClass = loader.loadClass(DetectionLocation.class.getName());
        Class<?> bundleClass = loader.loadClass(IBundle.class.getName());
        Object location =
                locationClass
                        .getConstructor(
                                String.class, Integer.class, Integer.class, List.class, bundleClass)
                        .newInstance("Test", 1, 0, List.of(), mock(bundleClass));

        // Use a real AES finding to exercise the aggregators and manager together.
        return loader.loadClass(AES.class.getName())
                .getConstructor(int.class, locationClass)
                .newInstance(128, location);
    }
}
