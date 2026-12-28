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
package com.ibm.mapper.model;

import com.ibm.mapper.model.collections.AssetCollection;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * The settings a scanner selected from a configuration file, and the assets they resolve to.
 *
 * <p>The node holds only what the report needs: the file, the format that labels its settings, each
 * setting as written in the scope that declares it, and the assets resolved from the values as its
 * {@link AssetCollection} child. It neither reads the file nor interprets a value. The scanner
 * parses the file, chooses the settings to report and resolves their assets. It should build them
 * with the shared mappers, e.g. {@code CipherSuiteMapper}, so they merge with the same assets found
 * elsewhere, and locate each at its setting with {@link Setting#locationIn}.
 *
 * <p>The report copies every value as written, so a secret must never be passed as a setting.
 * Report it as a {@link Credential} among the assets instead.
 */
public final class Configuration implements ILocatedNode {

    /** Lower-case words joined by {@code .}, {@code _} or {@code -}, e.g. {@code openssl}. */
    private static final Pattern FORMAT = Pattern.compile("[a-z0-9]+([._-][a-z0-9]+)*");

    /**
     * One setting as declared in its scope.
     *
     * @param scope the enclosing sections or blocks as written, outermost first, e.g. {@code
     *     [system_default_sect]} in OpenSSL or {@code [http, server]} in nginx; empty for a setting
     *     outside any scope
     * @param key the setting's name as written, e.g. {@code MinProtocol}
     * @param value the value as written
     * @param line the one-based line that declares the setting, or {@code null} if unknown
     */
    public record Setting(
            @Nonnull List<String> scope,
            @Nonnull String key,
            @Nonnull String value,
            @Nullable Integer line) {

        public Setting {
            scope = List.copyOf(scope);
            scope.forEach(name -> requireName(name, "scope"));
            requireName(key, "key");
            Objects.requireNonNull(value, "value");
            if (line != null && line < 1) {
                throw new IllegalArgumentException("Line numbers start at 1");
            }
        }

        /** A setting whose line is unknown. */
        public Setting(@Nonnull List<String> scope, @Nonnull String key, @Nonnull String value) {
            this(scope, key, value, null);
        }

        /**
         * The scope and key joined by {@code :}, e.g. {@code system_default_sect:MinProtocol}.
         *
         * <p>A {@code :} or {@code \} within a name is escaped with {@code \}, so two settings
         * share the result only if they share the scope and key.
         */
        @Nonnull
        public String qualifiedKey() {
            return Stream.concat(scope.stream(), Stream.of(key))
                    .map(name -> name.replace("\\", "\\\\").replace(":", "\\:"))
                    .collect(Collectors.joining(":"));
        }

        /**
         * Where the assets resolved from this setting were found: the file, the setting's line if
         * known, and its {@link #qualifiedKey()} as the first keyword.
         *
         * @param relativePath the file path relative to the scan root
         */
        @Nonnull
        public DetectionLocation locationIn(@Nonnull String relativePath) {
            return new DetectionLocation(
                    new DetectionLocation(relativePath).filePath(),
                    line,
                    null,
                    List.of(qualifiedKey()),
                    null);
        }

        private static void requireName(@Nonnull String name, @Nonnull String role) {
            Objects.requireNonNull(name, role);
            if (name.isBlank()) {
                throw new IllegalArgumentException("A " + role + " name must be nonblank");
            }
        }
    }

    @Nonnull private final String format;
    @Nonnull private final DetectionLocation detectionLocation;
    @Nonnull private final List<Setting> settings;
    @Nonnull private final Map<Class<? extends INode>, INode> children = new LinkedHashMap<>();

    /**
     * @param format the file's format, defined by the scanner and never read from the file, e.g.
     *     {@code openssl}
     * @param relativePath the file path relative to the scan root
     * @param settings the settings to report, in the order the file declares them
     * @param assets the assets resolved from the settings
     */
    public Configuration(
            @Nonnull String format,
            @Nonnull String relativePath,
            @Nonnull List<Setting> settings,
            @Nonnull List<INode> assets) {
        if (!FORMAT.matcher(format).matches()) {
            throw new IllegalArgumentException(
                    "A configuration format must be a lower-case label, e.g. openssl");
        }
        this.format = format;
        this.detectionLocation = new DetectionLocation(relativePath);
        this.settings = List.copyOf(settings);
        put(new AssetCollection(List.copyOf(assets)));
    }

    private Configuration(@Nonnull Configuration configuration) {
        this.format = configuration.format;
        this.detectionLocation = configuration.detectionLocation;
        this.settings = configuration.settings;

        // A collection's copy shares its members, so copy the resolved assets one by one.
        for (INode child : configuration.children.values()) {
            put(
                    child instanceof AssetCollection collection
                            ? new AssetCollection(
                                    collection.getCollection().stream()
                                            .map(INode::deepCopy)
                                            .toList())
                            : child.deepCopy());
        }
    }

    /** The label of the file's settings in the report, e.g. {@code openssl}. */
    @Nonnull
    public String getFormat() {
        return format;
    }

    @Nonnull
    public List<Setting> getSettings() {
        return settings;
    }

    @Nonnull
    public List<INode> getAssets() {
        return Optional.ofNullable(children.get(AssetCollection.class))
                .map(collection -> ((AssetCollection) collection).getCollection())
                .orElse(List.of());
    }

    @Override
    public void put(@Nonnull INode child) {
        children.put(child.getKind(), child);
    }

    @Override
    public boolean hasChildren() {
        return !children.isEmpty();
    }

    @Nonnull
    @Override
    public Map<Class<? extends INode>, INode> getChildren() {
        return children;
    }

    @Nonnull
    @Override
    public Class<? extends INode> getKind() {
        return Configuration.class;
    }

    @Override
    public boolean is(@Nonnull Class<? extends INode> type) {
        return getKind().equals(type);
    }

    /** The file path relative to the scan root. */
    @Nonnull
    @Override
    public String asString() {
        return detectionLocation.filePath();
    }

    @Nonnull
    @Override
    public DetectionLocation getDetectionContext() {
        return detectionLocation;
    }

    @Nonnull
    @Override
    public NodeOrigin getOrigin() {
        return NodeOrigin.DETECTED;
    }

    @Nonnull
    @Override
    public Optional<INode> hasChildOfType(@Nonnull Class<? extends INode> nodeType) {
        return Optional.ofNullable(children.get(nodeType));
    }

    @Override
    public void removeChildOfType(@Nonnull Class<? extends INode> nodeType) {
        children.remove(nodeType);
    }

    @Nonnull
    @Override
    public Configuration deepCopy() {
        return new Configuration(this);
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof Configuration other
                && format.equals(other.format)
                && detectionLocation.equals(other.detectionLocation)
                && settings.equals(other.settings);
    }

    @Override
    public int hashCode() {
        return Objects.hash(format, detectionLocation, settings);
    }
}
