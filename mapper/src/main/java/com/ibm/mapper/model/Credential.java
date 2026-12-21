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

import com.ibm.mapper.utils.DetectionLocation;
import java.util.Objects;
import javax.annotation.Nonnull;

/**
 * A credential found at a location in a scanned file.
 *
 * <p>The node records only the kind of credential and where it was found. It never holds the
 * matched value or any other text from the file. The credential type is written to the report as
 * the component name, so it must come from the detection rule (e.g. {@code "API token"}), never
 * from the scanned file or a display name built from it.
 */
public final class Credential extends Property implements ICryptographyMaterial {
    @Nonnull private final String credentialType;

    /**
     * @param credentialType the kind of credential, as defined by the detection rule
     * @param relativePath the file path relative to the scan root
     * @param lineNumber the one-based line where the credential begins
     */
    public Credential(
            @Nonnull String credentialType, @Nonnull String relativePath, int lineNumber) {
        this(credentialType, new DetectionLocation(relativePath, lineNumber));
    }

    private Credential(@Nonnull String credentialType, @Nonnull DetectionLocation location) {
        super(Credential.class, location);
        if (credentialType.isBlank()) {
            throw new IllegalArgumentException("Credential type must be nonblank");
        }
        this.credentialType = credentialType;
    }

    @Nonnull
    @Override
    public String asString() {
        return credentialType;
    }

    @Nonnull
    @Override
    public Credential deepCopy() {
        // Each copy owns its children and retains the credential type and location.
        Credential copy = new Credential(credentialType, detectionLocation);
        children.values().forEach(child -> copy.put(child.deepCopy()));
        return copy;
    }

    @Override
    public boolean equals(Object object) {
        return object instanceof Credential other
                && super.equals(other)
                && credentialType.equals(other.credentialType);
    }

    @Override
    public int hashCode() {
        return Objects.hash(super.hashCode(), credentialType);
    }
}
