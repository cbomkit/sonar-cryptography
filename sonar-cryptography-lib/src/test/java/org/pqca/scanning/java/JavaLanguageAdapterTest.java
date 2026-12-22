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
package org.pqca.scanning.java;

import static java.nio.charset.StandardCharsets.ISO_8859_1;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.ibm.mapper.model.INode;
import com.ibm.output.cyclondx.CBOMOutputFile;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import java.util.zip.ZipFile;
import javax.tools.ToolProvider;
import org.cyclonedx.model.Component;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.pqca.scanning.CBOM;
import org.pqca.scanning.Language;
import org.pqca.scanning.LanguageAdapter;
import org.pqca.scanning.SourceModule;
import org.pqca.utils.AssertableCBOM;

class JavaLanguageAdapterTest {
    private static final LanguageAdapter JAVA = LanguageAdapter.bundled().get(Language.JAVA);
    private static final Path FIXTURE = Path.of("src/test/files/java/bouncycastle/src/main/java");
    private static final String STUB = "org/bouncycastle/crypto/signers/MLDSASigner";

    @Test
    void analyzesOnlyTheSuppliedLooseAndTestSourcesOnce(@TempDir Path root) throws Exception {
        // A fresh walk would pick up the neighbor and normally exclude the test.
        String source =
                """
                import java.security.MessageDigest;
                class %s { // café
                    MessageDigest hash() throws Exception { return MessageDigest.getInstance("%s"); }
                }
                """;
        Path loose =
                Files.writeString(root.resolve("Loose.java"), source.formatted("Loose", "SHA-256"));
        Path tests = Files.createDirectories(root.resolve("src/test"));
        Path test =
                Files.writeString(
                        tests.resolve("HashTest.java"),
                        source.formatted("HashTest", "SHA-384"),
                        ISO_8859_1);
        Files.writeString(root.resolve("Omitted.java"), source.formatted("Omitted", "SHA-512"));

        // Count raw callbacks before the report can merge repeated findings.
        List<List<INode>> findings = new ArrayList<>();
        var result =
                JAVA.scan(
                        root, List.of(new SourceModule(root, List.of(loose, test))), findings::add);
        assertThat(result.numberOfScannedFiles()).isEqualTo(2);
        assertThat(findings).hasSize(2);

        // Both findings retain their exact checkout-relative paths.
        var collected = new CBOMOutputFile();
        findings.forEach(collected::add);
        var report = new AssertableCBOM(new CBOM(collected.getBom()));
        assertThat(report.hasDetectionWithNameAt("SHA-256", "Loose.java", 3)).isTrue();
        assertThat(report.hasDetectionWithNameAt("SHA-384", "src/test/HashTest.java", 3)).isTrue();
        assertThat(collected.getBom().getComponents())
                .extracting(Component::getName)
                .doesNotContain("SHA-512");
    }

    @Test
    void reportsTheFirstCollectorFailureEvenWhenTheAnalyzerHandlesIt() {
        // Provide two findings so we can detect a second call after the collector has failed.
        Path root = Path.of("src/test/files/checkout").toAbsolutePath();
        var modules =
                List.of(
                        new SourceModule(
                                root.resolve("first"),
                                List.of(root.resolve("first/src/Hash.java"))),
                        new SourceModule(
                                root.resolve("second"),
                                List.of(root.resolve("second/src/Hash.java"))));
        var failure = new IllegalStateException("collector closed");
        List<List<INode>> calls = new ArrayList<>();

        // Propagate the original exception to the caller, outside SonarJava's rule handling.
        assertThatThrownBy(() ->
                        JAVA.scan(
                                root,
                                modules,
                                nodes -> {
                                    calls.add(nodes);
                                    throw failure;
                                }))
                .isSameAs(failure);
        assertThat(calls).hasSize(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"jar", "zip"})
    void usesOnlySuppliedArchivesForTypeResolution(String extension, @TempDir Path temp)
            throws Exception {
        // Keep the stub's source and compiled classes outside the checkout.
        Path classes = Files.createDirectory(temp.resolve("classes"));
        compileStub(classes);

        // Include characters that Sonar normally treats as separators or globs.
        Path root = Files.createDirectory(temp.resolve("checkout"));
        Path source = Files.copy(FIXTURE.resolve("BcCrypto.java"), root.resolve("BcCrypto.java"));
        Path archive =
                Files.createDirectory(root.resolve("lib")).resolve("bc{1},stub." + extension);
        try (var jar = new JarOutputStream(Files.newOutputStream(archive))) {
            jar.putNextEntry(new JarEntry(STUB + ".class"));
            Files.copy(classes.resolve(STUB + ".class"), jar);
        }

        // An archive in another module still resolves MLDSASigner for the source.
        assertThat(JAVA.accepts(archive)).isTrue();
        var sources = new SourceModule(root, List.of(source));
        var libraries = new SourceModule(archive.getParent(), List.of(archive));
        var modules = List.of(sources, libraries);
        var collected = new CBOMOutputFile();
        var result = JAVA.scan(root, modules, collected::add);
        assertThat(result.numberOfScannedFiles()).isOne();
        assertThat(collected.getBom().getComponents())
                .extracting(Component::getName)
                .containsExactly("ML-DSA");

        // A directly configured scanner sees the same inputs and counts as the adapter.
        var scanner = new JavaScannerService(root.toFile());
        var direct = scanner.scan(modules);
        assertThat(direct.numberOfScannedFiles()).isEqualTo(result.numberOfScannedFiles());
        assertThat(direct.numberOfScannedLines()).isEqualTo(result.numberOfScannedLines());
        assertThat(direct.cbom().cycloneDXbom().getComponents())
                .extracting(Component::getName)
                .containsExactly("ML-DSA");

        // Reusing the scanner must neither retain the archive nor rediscover it on disk.
        var omitted = new CBOMOutputFile();
        scanner.scan(List.of(sources), omitted::add);
        JAVA.scan(root, List.of(sources), omitted::add);
        assertThat(omitted.getBom().getComponents()).isEmpty();
    }

    @Test
    void resolvesTypesOnlyFromTheModulesSelectedSources(@TempDir Path root) throws Exception {
        // The holder would turn the call into a SHA-512 finding if the analyzer read it.
        Path neighbor = Files.createDirectory(root.resolve("p"));
        Path holder = Files.writeString(neighbor.resolve("Names.java"), holder("p"));
        Path source = Files.writeString(root.resolve("Hash.java"), caller("p"));

        // The holder is on disk next to the source but not selected.
        var collected = new CBOMOutputFile();
        JAVA.scan(root, List.of(new SourceModule(root, List.of(source))), collected::add);
        assertThat(names(collected)).contains("SHA-256").doesNotContain("SHA-512");

        // Selected in the same module, it resolves.
        var selected = new CBOMOutputFile();
        JAVA.scan(root, List.of(new SourceModule(root, List.of(source, holder))), selected::add);
        assertThat(names(selected)).contains("SHA-256", "SHA-512");
    }

    @Test
    void neverFollowsALinkOutOfTheCheckoutDuringTypeResolution(@TempDir Path temp)
            throws Exception {
        // The link points at sources the caller's walk skipped.
        Path outside = Files.createDirectories(temp.resolve("outside/q"));
        Files.writeString(outside.resolve("Names.java"), holder("q"));
        Path root = Files.createDirectory(temp.resolve("checkout"));
        try {
            Files.createSymbolicLink(root.resolve("q"), outside);
        } catch (UnsupportedOperationException | IOException noLinks) {
            assumeTrue(false, "symbolic links are not supported here");
        }

        // Only the selected source and the JDK are available for type resolution.
        Path source = Files.writeString(root.resolve("Hash.java"), caller("q"));
        var collected = new CBOMOutputFile();
        JAVA.scan(root, List.of(new SourceModule(root, List.of(source))), collected::add);
        assertThat(names(collected)).contains("SHA-256").doesNotContain("SHA-512");
    }

    @Test
    void keepsTheJdkWhenASelectedClassSharesAJdkPackage(@TempDir Path temp) throws Exception {
        // A class in java.security would otherwise make the JDK's package ambiguous.
        Path classes = Files.createDirectory(temp.resolve("classes"));
        Path shadow =
                Files.writeString(
                        Files.createDirectories(temp.resolve("src/java/security"))
                                .resolve("Shadow.java"),
                        "package java.security; public class Shadow {}");
        assertThat(
                        ToolProvider.getSystemJavaCompiler()
                                .run(
                                        null,
                                        null,
                                        null,
                                        "--patch-module",
                                        "java.base=" + temp.resolve("src"),
                                        "-d",
                                        classes.toString(),
                                        shadow.toString()))
                .isZero();
        Path root = Files.createDirectory(temp.resolve("checkout"));
        Path archive = Files.createDirectory(root.resolve("lib")).resolve("shadow.jar");
        writeJar(
                archive,
                Map.of(
                        "java/security/Shadow.class",
                        Files.readAllBytes(classes.resolve("java/security/Shadow.class"))));

        // The JDK call is still reported.
        Path source = Files.writeString(root.resolve("Hash.java"), caller(null));
        var collected = new CBOMOutputFile();
        JAVA.scan(
                root,
                List.of(
                        new SourceModule(root, List.of(source)),
                        new SourceModule(archive.getParent(), List.of(archive))),
                collected::add);
        assertThat(names(collected)).containsExactly("SHA-256");
    }

    @ParameterizedTest
    @ValueSource(
            strings = {
                "android.jar",
                "rt.jar",
                "jrt-fs.jar",
                "x-jrt-fs.jar",
                "a[b.jar",
                "a]b.jar",
                "a[1]b.jar",
                "dir\\..\\escape.jar",
                "huge-entry.jar",
                "huge-directory-entry.jar",
                "lying-size.jar",
                "shared-stream.jar"
            })
    void skipsAnArchiveTheAnalyzerCouldNotUseSafely(String name, @TempDir Path temp)
            throws Exception {
        // Archive file names with \\ only exist where \\ is not the separator.
        assumeTrue(!name.contains("\\") || File.separatorChar == '/');

        // Each archive also holds the stub, so ML-DSA shows whether the scan used it.
        Path classes = Files.createDirectory(temp.resolve("classes"));
        compileStub(classes);
        byte[] stub = Files.readAllBytes(classes.resolve(STUB + ".class"));
        Path root = Files.createDirectory(temp.resolve("checkout"));
        Path lib = Files.createDirectory(root.resolve("lib"));
        Path archive = lib.resolve(name);
        switch (name) {
            case "huge-entry.jar" ->
                    writeJar(archive, Map.of(STUB + ".class", stub, "evil/Bomb.class", zeros()));
            case "huge-directory-entry.jar" ->
                    writeJar(archive, Map.of(STUB + ".class", stub, "evil/Bomb.class/", zeros()));
            case "lying-size.jar" -> lyingSizeJar(archive, stub);
            case "shared-stream.jar" -> sharedStreamJar(archive, stub);
            default -> writeJar(archive, Map.of(STUB + ".class", stub));
        }

        // A usable archive next to it keeps the scan working.
        Path usable = lib.resolve("usable.jar");
        writeJar(usable, Map.of("org/example/Unused.class", stub));
        Path source = Files.writeString(root.resolve("BcCrypto.java"), bcCaller());
        var collected = new CBOMOutputFile();
        JAVA.scan(
                root,
                List.of(
                        new SourceModule(root, List.of(source)),
                        new SourceModule(lib, List.of(archive, usable))),
                collected::add);
        assertThat(names(collected)).contains("SHA-256").doesNotContain("ML-DSA");
    }

    @Test
    void appliesTheLibrarySelectionToTheScan(@TempDir Path temp) throws Exception {
        // MLDSASigner's rule set starts at bcprov 1.84.
        Path classes = Files.createDirectory(temp.resolve("classes"));
        compileStub(classes);
        Path root = Files.createDirectory(temp.resolve("checkout"));
        Path lib = Files.createDirectory(root.resolve("lib"));
        Path archive = lib.resolve("bcprov.jar");
        writeJar(
                archive,
                Map.of(STUB + ".class", Files.readAllBytes(classes.resolve(STUB + ".class"))));
        Path source = Files.writeString(root.resolve("BcCrypto.java"), bcCaller());
        var modules =
                List.of(
                        new SourceModule(root, List.of(source)),
                        new SourceModule(lib, List.of(archive)));

        // An older release skips the rule, a newer one and no selection run it.
        var older = new CBOMOutputFile();
        JAVA.scan(root, modules, older::add, "bcprov@1.81");
        assertThat(names(older)).contains("SHA-256").doesNotContain("ML-DSA");
        for (String libraries : new String[] {"bcprov@1.84", null}) {
            var newer = new CBOMOutputFile();
            JAVA.scan(root, modules, newer::add, libraries);
            assertThat(names(newer)).as(String.valueOf(libraries)).contains("SHA-256", "ML-DSA");
        }
    }

    @Test
    void usesAnArchiveWithOtherPunctuationInItsName(@TempDir Path temp) throws Exception {
        // These names reach the analyzer unchanged.
        Path classes = Files.createDirectory(temp.resolve("classes"));
        compileStub(classes);
        byte[] stub = Files.readAllBytes(classes.resolve(STUB + ".class"));
        Path root = Files.createDirectory(temp.resolve("checkout"));
        Path lib = Files.createDirectory(root.resolve("lib"));
        Path source = Files.writeString(root.resolve("BcCrypto.java"), bcCaller());
        for (String name : List.of("a b.jar", "a,b.jar", "a{b}.jar", "a#b.jar", "a@1.jar")) {
            Path archive = lib.resolve(name);
            writeJar(archive, Map.of(STUB + ".class", stub));
            var collected = new CBOMOutputFile();
            JAVA.scan(
                    root,
                    List.of(
                            new SourceModule(root, List.of(source)),
                            new SourceModule(lib, List.of(archive))),
                    collected::add);
            assertThat(names(collected)).as(name).contains("SHA-256", "ML-DSA");
            Files.delete(archive);
        }
    }

    private static String holder(String packageName) {
        return """
        package %s;
        public class Names { public static final String DIGEST = "SHA-512"; }
        """
                .formatted(packageName);
    }

    private static String caller(String holderPackage) {
        String other =
                holderPackage == null
                        ? ""
                        : "Object other() throws Exception { return MessageDigest.getInstance(%s.Names.DIGEST); }"
                                .formatted(holderPackage);
        return """
        import java.security.MessageDigest;
        class Hash {
            Object known() throws Exception { return MessageDigest.getInstance("SHA-256"); }
            %s
        }
        """
                .formatted(other);
    }

    /** BcCrypto plus a JDK call, so a scan that lost its classpath reports nothing at all. */
    private static String bcCaller() throws IOException {
        return Files.readString(FIXTURE.resolve("BcCrypto.java"))
                .replace(
                        "public class BcCrypto {",
                        """
                        public class BcCrypto {
                            Object digest() throws Exception {
                                return java.security.MessageDigest.getInstance("SHA-256");
                            }
                        """);
    }

    private static byte[] zeros() {
        return new byte[(int) SelectedArchives.MAX_CLASS_BYTES + 1];
    }

    private static void writeJar(Path archive, Map<String, byte[]> entries) throws IOException {
        try (var jar = new JarOutputStream(Files.newOutputStream(archive))) {
            for (var entry : new TreeMap<>(entries).entrySet()) {
                jar.putNextEntry(new JarEntry(entry.getKey()));
                jar.write(entry.getValue());
            }
        }
    }

    /** A JAR whose directory declares a tiny size for an entry that inflates past the limit. */
    private static void lyingSizeJar(Path archive, byte[] stub) throws IOException {
        writeJar(archive, Map.of(STUB + ".class", stub, "evil/Bomb.class", zeros()));
        byte[] bytes = Files.readAllBytes(archive);
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        boolean patched = false;
        for (int i = 0; i + 46 <= bytes.length; i++) {
            if (buffer.getInt(i) != 0x02014b50) {
                continue;
            }
            int nameLength = Short.toUnsignedInt(buffer.getShort(i + 28));
            String entry = new String(bytes, i + 46, nameLength, StandardCharsets.UTF_8);
            if (entry.equals("evil/Bomb.class")) {
                buffer.putInt(i + 24, 100);
                patched = true;
            }
        }
        assertThat(patched).isTrue();
        Files.write(archive, bytes);
        try (var zip = new ZipFile(archive.toFile())) {
            assertThat(zip.getEntry("evil/Bomb.class").getSize()).isEqualTo(100);
        }
    }

    /** A JAR whose directory lists one large compressed stream under many class names. */
    private static void sharedStreamJar(Path archive, byte[] stub) throws IOException {
        // Write one entry just under the per-class limit, then copy its directory record.
        long below = SelectedArchives.MAX_CLASS_BYTES - 1024;
        writeJar(archive, Map.of(STUB + ".class", stub, "evil/Big.class", new byte[(int) below]));
        byte[] bytes = Files.readAllBytes(archive);
        ByteBuffer buffer = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN);
        int end = bytes.length - 22;
        int directory = buffer.getInt(end + 16);
        int records = Short.toUnsignedInt(buffer.getShort(end + 10));

        // Find the large entry's directory record.
        int offset = directory;
        int record = -1;
        int length = 0;
        for (int n = 0; n < records; n++) {
            int nameLength = Short.toUnsignedInt(buffer.getShort(offset + 28));
            int extra = Short.toUnsignedInt(buffer.getShort(offset + 30));
            int comment = Short.toUnsignedInt(buffer.getShort(offset + 32));
            int size = 46 + nameLength + extra + comment;
            if (new String(bytes, offset + 46, nameLength, StandardCharsets.UTF_8)
                    .equals("evil/Big.class")) {
                record = offset;
                length = size;
            }
            offset += size;
        }
        assertThat(record).isPositive();

        // Repeat it under distinct names until the total exceeds the archive limit.
        int copies = (int) (SelectedArchives.MAX_ARCHIVE_BYTES / below) + 1;
        var out = new ByteArrayOutputStream();
        out.write(bytes, 0, end);
        for (int n = 0; n < copies; n++) {
            byte[] copy = Arrays.copyOfRange(bytes, record, record + length);
            byte[] name = "evil/Big.class".getBytes(StandardCharsets.UTF_8);
            String renamed = "evil/%03d.class".formatted(n);
            assertThat(renamed.length()).isEqualTo(name.length);
            System.arraycopy(renamed.getBytes(StandardCharsets.UTF_8), 0, copy, 46, name.length);
            out.write(copy);
        }
        int added = copies * length;
        ByteBuffer trailer = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN);
        trailer.put(bytes, end, 22);
        trailer.putShort(8, (short) (records + copies));
        trailer.putShort(10, (short) (records + copies));
        trailer.putInt(12, buffer.getInt(end + 12) + added);
        out.write(trailer.array());
        Files.write(archive, out.toByteArray());
        assertThat(Files.size(archive)).isLessThan(SelectedArchives.MAX_CLASS_BYTES);
    }

    private static void compileStub(Path classes) {
        assertThat(
                        ToolProvider.getSystemJavaCompiler()
                                .run(
                                        null,
                                        null,
                                        null,
                                        "-d",
                                        classes.toString(),
                                        FIXTURE.resolve(STUB + ".java").toString()))
                .isZero();
    }

    private static List<String> names(CBOMOutputFile collected) {
        return collected.getBom().getComponents().stream().map(Component::getName).toList();
    }
}
