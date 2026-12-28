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
package com.ibm.mapper.model;

import com.ibm.mapper.model.collections.CertificateChain;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class Protocol implements IAsset {
    @Nonnull protected final Map<Class<? extends INode>, INode> children;
    @Nonnull protected final Class<? extends Protocol> kind;
    @Nonnull protected final DetectionLocation detectionLocation;
    @Nonnull protected final String type;
    @Nullable private final String identity;

    public Protocol(@Nonnull Protocol protocol, @Nonnull final Class<? extends Protocol> asKind) {
        this.type = protocol.type;
        this.identity = protocol.identity;
        this.children = new LinkedHashMap<>(protocol.getChildren());
        this.detectionLocation = protocol.detectionLocation;
        this.kind = asKind;
    }

    public Protocol(@Nonnull String type, @Nonnull DetectionLocation detectionLocation) {
        this(type, detectionLocation, null);
    }

    /**
     * @param identity caller-supplied identity for grouping observations in the report, e.g. {@code
     *     host:port} with the SNI name when it differs from the host. Equal identities share one
     *     {@code protocol@id:<identity>} component, even across versions. A null or blank identity
     *     groups settings by protocol name instead.
     */
    public Protocol(
            @Nonnull String type,
            @Nonnull DetectionLocation detectionLocation,
            @Nullable String identity) {
        this.type = type;
        this.identity = identity == null || identity.isBlank() ? null : identity;
        this.children = new LinkedHashMap<>();
        this.detectionLocation = detectionLocation;
        this.kind = Protocol.class;
    }

    private Protocol(@Nonnull Protocol protocol) {
        this.children = new LinkedHashMap<>();
        this.kind = protocol.kind;
        this.detectionLocation = protocol.detectionLocation;
        this.type = protocol.type;
        this.identity = protocol.identity;
    }

    @Override
    public final boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Protocol protocol)) return false;

        return kind.equals(protocol.kind)
                && detectionLocation.equals(protocol.detectionLocation)
                && type.equals(protocol.type)
                && Objects.equals(identity, protocol.identity);
    }

    @Override
    public int hashCode() {
        return Objects.hash(kind, detectionLocation, type, identity);
    }

    @Override
    @Nonnull
    public Map<Class<? extends INode>, INode> getChildren() {
        return children;
    }

    @Override
    @Nonnull
    public Class<? extends Protocol> getKind() {
        return kind;
    }

    @Nonnull
    @Override
    public String asString() {
        return type;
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
    public String getType() {
        return type;
    }

    @Nonnull
    public Optional<String> getIdentity() {
        return Optional.ofNullable(identity);
    }

    /** Certificates in the order presented, independent of any issuer relationships. */
    @Nonnull
    public List<Certificate> getCertificates() {
        if (children.get(CertificateChain.class) instanceof CertificateChain chain) {
            return chain.getCollection();
        }
        return children.get(Certificate.class) instanceof Certificate single
                ? List.of(single)
                : List.of();
    }

    @Nonnull
    @Override
    public Optional<INode> hasChildOfType(@Nonnull Class<? extends INode> nodeType) {
        return Optional.ofNullable(children.get(nodeType));
    }

    @Override
    public void removeChildOfType(@Nonnull Class<? extends INode> nodeType) {
        this.children.remove(nodeType);
        if (nodeType == Certificate.class) {
            children.remove(CertificateChain.class);
        }
    }

    @Nonnull
    @Override
    public Protocol deepCopy() {
        Protocol copy = new Protocol(this);
        for (INode child : this.children.values()) {
            copy.children.put(child.getKind(), child.deepCopy());
        }
        return copy;
    }

    public boolean is(@Nonnull final Class<? extends INode> type) {
        return this.getKind().equals(type);
    }

    /** Each certificate appends to the presented chain instead of replacing its predecessor. */
    @Override
    public void put(@Nonnull INode child) {
        if (child instanceof Certificate certificate) {
            // Keep a single certificate directly accessible by kind, including on reattachment
            // after enrichment. Only a second certificate needs a collection.
            if (children.get(CertificateChain.class) instanceof CertificateChain chain) {
                final List<Certificate> certificates = new ArrayList<>(chain.getCollection());
                certificates.add(certificate);
                child = new CertificateChain(certificates);
            } else if (children.get(Certificate.class) instanceof Certificate first
                    && !first.equals(certificate)) {
                child = new CertificateChain(List.of(first, certificate));
            }
        }
        if (child instanceof CertificateChain) {
            children.remove(Certificate.class);
        }
        this.children.put(child.getKind(), child);
    }

    @Override
    public boolean hasChildren() {
        return !this.children.isEmpty();
    }

    @Override
    public String toString() {
        return type;
    }
}
