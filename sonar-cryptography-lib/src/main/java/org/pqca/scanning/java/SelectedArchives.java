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

import jakarta.annotation.Nonnull;
import jakarta.annotation.Nullable;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Keeps the selected archives that the Java analyzer can read safely. A checkout's archives are
 * untrusted. The compiler parses each classpath entry, reads every class it resolves into memory
 * and gives up its classpath, or the running JDK, for some archive names.
 */
final class SelectedArchives {
    private static final Logger LOGGER = LoggerFactory.getLogger(SelectedArchives.class);

    /** Archive names SonarJava treats as a replacement for the running JDK. */
    private static final Set<String> JDK_ARCHIVES = Set.of("rt.jar", "android.jar");

    /** Larger than any class file a compiler emits, which is limited by its 64 KiB tables. */
    static final long MAX_CLASS_BYTES = 64L * 1024 * 1024;

    /** Bounds the work of checking one archive, whose entries may share one compressed stream. */
    static final long MAX_ARCHIVE_BYTES = 1024L * 1024 * 1024;

    private SelectedArchives() {}

    @Nonnull
    static Set<File> usable(@Nonnull Set<File> archives) {
        Set<File> usable = new LinkedHashSet<>();
        for (File archive : archives) {
            String problem = problem(archive);
            if (problem == null) {
                usable.add(archive);
            } else {
                LOGGER.warn("Skipping {}: {}", archive, problem);
            }
        }
        return usable;
    }

    @Nullable private static String problem(@Nonnull File archive) {
        // The compiler would split the path, turn \ into a directory separator or read [ and ]
        // as access rules, so the archive it opens could differ from the selected one.
        String path = archive.getPath();
        for (char special : new char[] {File.pathSeparatorChar, '\\', '[', ']'}) {
            if (File.separatorChar != special && path.indexOf(special) >= 0) {
                return "the path contains '" + special + "', which the compiler would reinterpret";
            }
        }

        // Keep the running JDK's types available to every source.
        String name = archive.getName();
        if (JDK_ARCHIVES.contains(name) || name.endsWith("jrt-fs.jar")) {
            return "the name would replace the running JDK";
        }

        // Entry sizes in the archive's directory can be wrong, so inflate each class to check.
        // Lookups for a class fall back to a directory entry of the same name, so measure those.
        try (ZipFile zip = new ZipFile(archive)) {
            long budget = MAX_ARCHIVE_BYTES;
            Enumeration<? extends ZipEntry> entries = zip.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String entryName = entry.getName();
                if (!entryName.endsWith(".class") && !entryName.endsWith(".class/")) {
                    continue;
                }
                long size = inflatedSize(zip, entry, Math.min(MAX_CLASS_BYTES, budget));
                if (size > MAX_CLASS_BYTES) {
                    return entryName + " is larger than " + MAX_CLASS_BYTES + " bytes";
                }
                budget -= size;
                if (budget <= 0) {
                    return "its classes are larger than " + MAX_ARCHIVE_BYTES + " bytes in total";
                }
            }
        } catch (IOException | RuntimeException unreadable) {
            return "it cannot be read as a ZIP archive (" + unreadable.getMessage() + ")";
        }
        return null;
    }

    /** The entry's inflated size, or a value above {@code limit} once it is exceeded. */
    private static long inflatedSize(@Nonnull ZipFile zip, @Nonnull ZipEntry entry, long limit)
            throws IOException {
        if (entry.getSize() > limit) {
            return entry.getSize();
        }
        try (InputStream in = zip.getInputStream(entry)) {
            long read = 0;
            byte[] buffer = new byte[8192];
            for (int n = in.read(buffer); n >= 0; n = in.read(buffer)) {
                read += n;
                if (read > limit) {
                    return read;
                }
            }
            return read;
        }
    }
}
