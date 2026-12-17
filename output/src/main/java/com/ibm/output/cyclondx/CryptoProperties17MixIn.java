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
package com.ibm.output.cyclondx;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;
import com.ibm.mapper.model.Sha256Fingerprint;
import java.util.List;
import java.util.Map;
import javax.annotation.Nonnull;
import org.cyclonedx.Version;
import org.cyclonedx.model.Hash;
import org.cyclonedx.model.VersionFilter;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;

/**
 * Core 13.5.0 serializes subclasses but reads the declared types, discarding the new properties.
 * Bind both sides to the same types until CycloneDX/cyclonedx-core-java#1014 ships (see #771).
 */
public abstract class CryptoProperties17MixIn {
    @JsonDeserialize(as = CertificateProperties17.class)
    abstract void setCertificateProperties(CertificateProperties properties);

    @JsonDeserialize(as = RelatedCryptoMaterialProperties17.class)
    abstract void setRelatedCryptoMaterialProperties(RelatedCryptoMaterialProperties properties);

    @Nonnull
    static Hash hash(@Nonnull Sha256Fingerprint fingerprint) {
        return new Hash(Hash.Algorithm.SHA_256, fingerprint.hex());
    }

    static final class CertificateProperties17 extends CertificateProperties {
        @VersionFilter(Version.VERSION_17)
        public String serialNumber;

        @VersionFilter(Version.VERSION_17)
        public Hash fingerprint;

        @VersionFilter(Version.VERSION_17)
        public String certificateFileExtension;

        @VersionFilter(Version.VERSION_17)
        public List<Extension> certificateExtensions;

        // Preserve lifecycle information supplied in an input CBOM. Scans cannot infer it
        // from the certificate's validity period.
        @VersionFilter(Version.VERSION_17)
        public List<Map<String, String>> certificateState;

        @VersionFilter(Version.VERSION_17)
        public String creationDate;

        @VersionFilter(Version.VERSION_17)
        public String activationDate;

        @VersionFilter(Version.VERSION_17)
        public String deactivationDate;

        @VersionFilter(Version.VERSION_17)
        public String revocationDate;

        @VersionFilter(Version.VERSION_17)
        public String destructionDate;
    }

    /** Each entry uses either the common or the custom name/value pair, never both. */
    @JsonIgnoreProperties(ignoreUnknown = true)
    @JsonInclude(JsonInclude.Include.NON_NULL)
    record Extension(
            String commonExtensionName,
            String commonExtensionValue,
            String customExtensionName,
            String customExtensionValue) {
        static Extension common(String name, String value) {
            return new Extension(name, value, null, null);
        }

        static Extension custom(String name, String value) {
            return new Extension(null, null, name, value);
        }
    }

    static final class RelatedCryptoMaterialProperties17 extends RelatedCryptoMaterialProperties {
        @VersionFilter(Version.VERSION_17)
        public Hash fingerprint;
    }
}
