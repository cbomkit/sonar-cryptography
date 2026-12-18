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
package com.ibm.output.cyclondx.builder;

import com.ibm.mapper.model.Certificate;
import java.time.Instant;
import java.util.List;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.evidence.Occurrence;

public class CertificateComponentBuilder implements ICertificateComponentBuilder {
    @Nonnull private final Component component;
    @Nonnull private final CryptoProperties cryptoProperties;
    @Nonnull private final CertificateProperties certificateProperties;

    protected CertificateComponentBuilder() {
        this(new Component(), new CryptoProperties(), new CertificateProperties());
    }

    private CertificateComponentBuilder(
            @Nonnull Component component,
            @Nonnull CryptoProperties cryptoProperties,
            @Nonnull CertificateProperties certificateProperties) {
        this.component = component;
        this.cryptoProperties = cryptoProperties;
        this.certificateProperties = certificateProperties;
    }

    @Nonnull
    public static ICertificateComponentBuilder create() {
        return new CertificateComponentBuilder();
    }

    @Nonnull
    public static ICertificateComponentBuilder create(@Nonnull CertificateProperties properties) {
        return new CertificateComponentBuilder(new Component(), new CryptoProperties(), properties);
    }

    /** Keep supplied identities distinct from occurrence UUIDs, even for UUID-shaped values. */
    @Nonnull
    public static String nameOf(@Nonnull Certificate certificate) {
        return certificate
                .getIdentity()
                .map(identity -> "certificate@id:" + identity)
                .orElseGet(certificate::asString);
    }

    @Nonnull
    @Override
    public ICertificateComponentBuilder certificate(@Nullable Certificate certificate) {
        if (certificate == null) {
            return new CertificateComponentBuilder(
                    component, cryptoProperties, certificateProperties);
        }

        this.component.setName(nameOf(certificate));
        this.component.setBomRef(certificate.getUuid().toString());

        // Preserve decoded metadata without inferring missing values or relationship targets.
        this.certificateProperties.setSubjectName(certificate.getSubjectName().orElse(null));
        this.certificateProperties.setIssuerName(certificate.getIssuerName().orElse(null));
        this.certificateProperties.setNotValidBefore(
                certificate.getNotValidBefore().map(Instant::toString).orElse(null));
        this.certificateProperties.setNotValidAfter(
                certificate.getNotValidAfter().map(Instant::toString).orElse(null));
        this.certificateProperties.setCertificateFormat(
                certificate.getCertificateFormat().orElse(null));
        return new CertificateComponentBuilder(component, cryptoProperties, certificateProperties);
    }

    @Nonnull
    @Override
    public ICertificateComponentBuilder occurrences(@Nullable Occurrence... occurrences) {
        if (occurrences == null) {
            return new CertificateComponentBuilder(
                    component, cryptoProperties, certificateProperties);
        }

        // Retain the occurrence precision supplied by the output layer.
        final Evidence evidence = new Evidence();
        evidence.setOccurrences(List.of(occurrences));
        this.component.setEvidence(evidence);
        return new CertificateComponentBuilder(component, cryptoProperties, certificateProperties);
    }

    @Nonnull
    @Override
    public Component build() {
        // Certificates have their own crypto properties alongside algorithms and protocols.
        this.cryptoProperties.setAssetType(AssetType.CERTIFICATE);
        this.cryptoProperties.setCertificateProperties(this.certificateProperties);

        // Publish the certificate as a cryptographic asset component.
        this.component.setType(Component.Type.CRYPTOGRAPHIC_ASSET);
        this.component.setCryptoProperties(this.cryptoProperties);
        return this.component;
    }
}
