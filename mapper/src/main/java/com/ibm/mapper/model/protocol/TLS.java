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
package com.ibm.mapper.model.protocol;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.Version;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.utils.DetectionLocation;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public final class TLS extends Protocol {

    public TLS(@Nonnull DetectionLocation detectionLocation) {
        this(detectionLocation, null);
    }

    public TLS(@Nonnull DetectionLocation detectionLocation, @Nullable String identity) {
        super(new Protocol("TLS", detectionLocation, identity), TLS.class);
    }

    public TLS(@Nonnull Version version) {
        this(version, null);
    }

    /**
     * Use the endpoint (including distinct SNI, if any) as the identity of a live observation.
     * Attach certificates in the order the peer sent them:
     *
     * <pre>{@code
     * String endpoint = "a.example.test:443";
     * DetectionLocation location = DetectionLocation.nonFile(endpoint);
     * TLS tls = new TLS(new Version("1.3", location), endpoint);
     * tls.put(leaf);
     * tls.put(intermediate);
     * }</pre>
     */
    public TLS(@Nonnull Version version, @Nullable String identity) {
        super(
                new Protocol("TLSv" + version.asString(), version.getDetectionContext(), identity),
                TLS.class);
        this.put(version);
    }

    public TLS(@Nonnull NamedGroup group) {
        this(group, null);
    }

    public TLS(@Nonnull NamedGroup group, @Nullable String identity) {
        this(group.getDetectionContext(), identity);
        this.put(group);
    }

    @Nonnull
    public Optional<Version> getVersion() {
        INode node = this.getChildren().get(Version.class);
        if (node == null) {
            return Optional.empty();
        }
        return Optional.of((Version) node);
    }

    @Nonnull
    public Optional<CipherSuiteCollection> getCipherSuits() {
        INode node = this.getChildren().get(CipherSuiteCollection.class);
        if (node == null) {
            return Optional.empty();
        }
        return Optional.of((CipherSuiteCollection) node);
    }
}
