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
package com.ibm.plugin.rules.detection.version;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.Collections;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import javax.annotation.Nonnull;

/**
 * The public types of a .NET reference pack, read from its reference assemblies.
 *
 * <p>Each assembly is read as ECMA-335 metadata: its {@code TypeDef} table lists every type it
 * defines, with its namespace, name and visibility. Only top-level public types are kept, without a
 * generic arity, e.g. {@code System.Security.Cryptography.MLKem}. An assembly that only forwards
 * types defines none; the assembly the type forwards to defines it.
 */
final class DotNetReferencePacks {

    private static final Path DIRECTORY = Path.of("target/dotnet-ref");
    private static final Map<String, Set<String>> TYPES_BY_PACKAGE = new ConcurrentHashMap<>();

    private DotNetReferencePacks() {
        // utility
    }

    /** The public types of every assembly under {@code prefix} in the pinned package. */
    @Nonnull
    static Set<String> types(@Nonnull String packageFile, @Nonnull String prefix) {
        return TYPES_BY_PACKAGE.computeIfAbsent(
                packageFile + "!" + prefix,
                key -> {
                    final Path pack = DIRECTORY.resolve(packageFile);
                    if (!pack.toFile().isFile()) {
                        throw new IllegalStateException(
                                pack
                                        + " is missing; run `mvn -pl csharp generate-test-resources` to fetch it");
                    }
                    final Set<String> types = new TreeSet<>();
                    try (ZipFile zip = new ZipFile(pack.toFile())) {
                        for (ZipEntry entry : Collections.list(zip.entries())) {
                            if (entry.getName().startsWith(prefix)
                                    && entry.getName().endsWith(".dll")) {
                                try (InputStream in = zip.getInputStream(entry)) {
                                    final byte[] assembly = in.readAllBytes();
                                    if (isManaged(assembly)) {
                                        types.addAll(publicTypes(assembly));
                                    }
                                }
                            }
                        }
                    } catch (IOException e) {
                        throw new UncheckedIOException(e);
                    }
                    return Collections.unmodifiableSet(types);
                });
    }

    /** Whether the PE image has a CLI header, i.e. holds metadata. */
    private static boolean isManaged(@Nonnull byte[] image) {
        final ByteBuffer buffer = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        final int optionalHeader = buffer.getInt(0x3c) + 24;
        final boolean pe32Plus = (buffer.getShort(optionalHeader) & 0xffff) == 0x20b;
        // the 15th data directory is the CLI header
        return buffer.getInt(optionalHeader + (pe32Plus ? 112 : 96) + 14 * 8) != 0;
    }

    @Nonnull
    private static Set<String> publicTypes(@Nonnull byte[] image) {
        final ByteBuffer buffer = ByteBuffer.wrap(image).order(ByteOrder.LITTLE_ENDIAN);
        final int coffHeader = buffer.getInt(0x3c) + 4;
        final int sectionCount = buffer.getShort(coffHeader + 2) & 0xffff;
        final int optionalHeaderSize = buffer.getShort(coffHeader + 16) & 0xffff;
        final int optionalHeader = coffHeader + 20;
        final boolean pe32Plus = (buffer.getShort(optionalHeader) & 0xffff) == 0x20b;
        final int cliHeaderRva = buffer.getInt(optionalHeader + (pe32Plus ? 112 : 96) + 14 * 8);
        final Sections sections =
                new Sections(buffer, optionalHeader + optionalHeaderSize, sectionCount);

        final int metadata = sections.offset(buffer.getInt(sections.offset(cliHeaderRva) + 8));
        final int versionLength = buffer.getInt(metadata + 12);
        final int streamCount = buffer.getShort(metadata + 16 + versionLength + 2) & 0xffff;
        int stream = metadata + 16 + versionLength + 4;
        int tables = -1;
        int strings = -1;
        for (int i = 0; i < streamCount; i++) {
            final int offset = buffer.getInt(stream);
            final int nameStart = stream + 8;
            int nameEnd = nameStart;
            while (image[nameEnd] != 0) {
                nameEnd++;
            }
            final String name =
                    new String(image, nameStart, nameEnd - nameStart, StandardCharsets.US_ASCII);
            if (name.equals("#~") || name.equals("#-")) {
                tables = metadata + offset;
            } else if (name.equals("#Strings")) {
                strings = metadata + offset;
            }
            // stream names are padded to a 4-byte boundary
            stream = (nameEnd + 4) & ~3;
        }

        final int heapSizes = image[tables + 6];
        final long present = buffer.getLong(tables + 8);
        final int[] rows = new int[64];
        int cursor = tables + 24;
        for (int table = 0; table < 64; table++) {
            if ((present >> table & 1) != 0) {
                rows[table] = buffer.getInt(cursor);
                cursor += 4;
            }
        }
        final int stringIndex = (heapSizes & 1) != 0 ? 4 : 2;
        final int guidIndex = (heapSizes & 2) != 0 ? 4 : 2;
        final int moduleRow = 2 + stringIndex + 3 * guidIndex;
        // TypeRef: ResolutionScope coded index, then name and namespace
        final int typeRefRow = codedIndex(rows, 0x00, 0x1a, 0x23, 0x01) + 2 * stringIndex;
        // TypeDef: flags, name, namespace, extends, field list, method list
        final int typeDefRow =
                4
                        + 2 * stringIndex
                        + codedIndex(rows, 0x02, 0x01, 0x1b)
                        + simpleIndex(rows, 0x04)
                        + simpleIndex(rows, 0x06);
        final int typeDefs = cursor + rows[0x00] * moduleRow + rows[0x01] * typeRefRow;

        final Set<String> types = new TreeSet<>();
        for (int row = 0; row < rows[0x02]; row++) {
            final int at = typeDefs + row * typeDefRow;
            // visibility 1 is public; nested types (2 to 7) are reached through their outer type
            if ((buffer.getInt(at) & 0x7) != 1) {
                continue;
            }
            final String name = string(image, strings, index(buffer, at + 4, stringIndex));
            final String namespace =
                    string(image, strings, index(buffer, at + 4 + stringIndex, stringIndex));
            types.add(
                    (namespace.isEmpty() ? "" : namespace + ".") + name.replaceFirst("`\\d+$", ""));
        }
        return types;
    }

    private static int simpleIndex(@Nonnull int[] rows, int table) {
        return rows[table] < 65536 ? 2 : 4;
    }

    /** A coded index is 2 bytes if every table it can point to fits in the bits left. */
    private static int codedIndex(@Nonnull int[] rows, int... tables) {
        final int tagBits = 32 - Integer.numberOfLeadingZeros(tables.length - 1);
        int largest = 0;
        for (int table : tables) {
            largest = Math.max(largest, rows[table]);
        }
        return largest < (1 << (16 - tagBits)) ? 2 : 4;
    }

    private static int index(@Nonnull ByteBuffer buffer, int at, int size) {
        return size == 2 ? buffer.getShort(at) & 0xffff : buffer.getInt(at);
    }

    @Nonnull
    private static String string(@Nonnull byte[] image, int heap, int index) {
        int end = heap + index;
        while (image[end] != 0) {
            end++;
        }
        return new String(image, heap + index, end - heap - index, StandardCharsets.UTF_8);
    }

    /** Maps a relative virtual address to its offset in the file. */
    private record Sections(@Nonnull ByteBuffer buffer, int table, int count) {
        int offset(int rva) {
            for (int section = 0; section < count; section++) {
                final int header = table + section * 40;
                final int size = Math.max(buffer.getInt(header + 8), 1);
                final int start = buffer.getInt(header + 12);
                if (rva >= start && rva < start + size) {
                    return rva - start + buffer.getInt(header + 20);
                }
            }
            throw new IllegalStateException("no section holds RVA " + rva);
        }
    }
}
