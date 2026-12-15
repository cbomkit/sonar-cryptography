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
 * sonar-java, sonar-python or sonar-cxx, or without any of them on a C#-only project. Reproduces
 * that by hiding the analyzers' packages from the plugin's classloader, then loads every registered
 * extension and runs the CBOM post-job's manager.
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

    @ParameterizedTest(name = "java={0}, python={1}, cxx={2}")
    @CsvSource({
        "true,false,true",
        "false,true,false",
        "false,false,false",
        "true,true,true",
        "false,false,true"
    })
    void registersAvailableAnalyzers(boolean java, boolean python, boolean cxx) throws Exception {
        // The active profiles determine which language adapters are on the test classpath.
        boolean javaSelected = hasLanguageModule("Java");
        boolean pythonSelected = hasLanguageModule("Python");
        boolean goSelected = hasLanguageModule("Go");
        boolean csharpSelected = hasLanguageModule("CSharp");
        boolean cxxSelected = hasLanguageModule("Cxx");
        boolean javaAvailable = javaSelected && java;
        boolean pythonAvailable = pythonSelected && python;
        boolean cxxAvailable = cxxSelected && cxx;

        // Reproduce the scanner classpath for the project's detected languages.
        List<String> hidden = new ArrayList<>();
        if (!java) {
            hidden.addAll(List.of("org.sonar.plugins.java.", "org.sonar.java."));
        }
        if (!python) {
            hidden.addAll(List.of("org.sonar.plugins.python.", "org.sonar.python."));
        }
        if (!cxx) {
            hidden.addAll(List.of("org.sonar.plugins.cxx.", "org.sonar.cxx.", "com.sonar.cxx."));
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

            // Selected modules always register their rules. Scanner extensions also need the
            // analyzer.
            List<Class<?>> extensions = new ArrayList<>();
            for (Object extension : context.getExtensions()) {
                if (extension instanceof Class<?> extensionClass) {
                    extensions.add(extensionClass);
                }
            }
            List<String> names = extensions.stream().map(Class::getSimpleName).toList();
            assertExtension(names, "JavaScannerRuleDefinition", javaSelected);
            assertExtension(names, "PythonScannerRuleDefinition", pythonSelected);
            assertExtension(names, "GoScannerRuleDefinition", goSelected);
            assertExtension(names, "CSharpScannerRuleDefinition", csharpSelected);
            assertExtension(names, "CxxScannerRuleDefinition", cxxSelected);
            assertExtension(names, "JavaCheckRegistrar", javaAvailable);
            assertExtension(names, "JavaDetachedIssueSensor", javaAvailable);
            assertExtension(names, "PythonCheckRegistrar", pythonAvailable);
            assertExtension(names, "CryptoGoSensor", goSelected);
            assertExtension(names, "CryptoCSharpSensor", csharpSelected);
            assertExtension(names, "CxxCheckRegistrar", cxxAvailable);
            assertThat(names).contains("OutputFileJob");

            // What the scanner's container does: load each extension and read its annotations.
            for (Class<?> extension : extensions) {
                assertThatCode(() ->
                                Class.forName(extension.getName(), true, loader).getAnnotations())
                        .as("loading %s with hidden packages %s", extension.getSimpleName(), hidden)
                        .doesNotThrowAnyException();
            }

            // Check that each available scanner contributes findings and can clear its state.
            List<String> aggregators = new ArrayList<>();
            if (goSelected) {
                aggregators.add("GoAggregator");
            }
            if (csharpSelected) {
                aggregators.add("CSharpAggregator");
            }
            if (cxxAvailable) {
                aggregators.add("CxxAggregator");
            }
            if (javaAvailable) {
                aggregators.add("JavaAggregator");
            }
            if (pythonAvailable) {
                aggregators.add("PythonAggregator");
            }
            assertScanState(loader, aggregators);
        }
    }

    private static boolean hasLanguageModule(@Nonnull String language) {
        return MissingAnalyzerTest.class
                        .getClassLoader()
                        .getResource("com/ibm/plugin/" + language + "LanguageModule.class")
                != null;
    }

    private static void assertExtension(
            @Nonnull List<String> names, @Nonnull String extension, boolean expected) {
        assertThat(names.contains(extension)).as("extension %s", extension).isEqualTo(expected);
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
        Object location =
                locationClass
                        .getConstructor(
                                String.class,
                                Integer.class,
                                Integer.class,
                                List.class,
                                String.class)
                        .newInstance("Test", 1, 0, List.of(), "test");

        // Use a real AES finding to exercise the aggregators and manager together.
        return loader.loadClass(AES.class.getName())
                .getConstructor(int.class, locationClass)
                .newInstance(128, location);
    }
}
