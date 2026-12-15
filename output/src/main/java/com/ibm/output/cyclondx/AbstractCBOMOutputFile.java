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

import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.INode;
import com.ibm.output.AbstractOutputFile;
import com.ibm.output.Constants;
import com.ibm.output.behavior.BehaviorCollector;
import com.ibm.output.behavior.CryptoBehavior;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Date;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.UUID;
import javax.annotation.Nonnull;
import org.apache.commons.io.FileUtils;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.generators.json.BomJsonGenerator;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.LifecycleChoice;
import org.cyclonedx.model.Lifecycles;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.OrganizationalEntity;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.metadata.ToolInformation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * A CBOM document, independent of the CycloneDX version it is written in. It states what every
 * version records about the document: its serial number, timestamp, the scanner as its tool, the
 * lifecycle phase of a source scan and, if {@link CBOMOptions#subject()} names it, the software it
 * describes. With {@link CBOMOptions#behaviorsEnabled()}, it also collects the security behaviors
 * of the findings. A subclass places the subject, the findings and the behaviors where its version
 * keeps them.
 *
 * <p>The subject and coverage are stated as the PKI Consortium's CBOM profiles read them
 * (https://pkic.github.io/cbom/): the subject is a product, and the inventory of it is incomplete,
 * because a static scan cannot show that it found every use of cryptography.
 */
public abstract class AbstractCBOMOutputFile extends AbstractOutputFile {
    private static final Logger LOGGER = LoggerFactory.getLogger(AbstractCBOMOutputFile.class);

    public static final String SUBJECT_TYPE_PROPERTY = "pkic:profile:subjectType";

    // The profiles' type for software as built, as opposed to one deployment of it.
    protected static final String SUBJECT_TYPE_PRODUCT = "product";

    @Nonnull private final CBOMOptions options;
    @Nonnull private final BehaviorCollector behaviorCollector = new BehaviorCollector();

    protected AbstractCBOMOutputFile(@Nonnull CBOMOptions options) {
        super(options.projectDirectory());
        this.options = options;
    }

    /** The CycloneDX version the document is written in. */
    @Nonnull
    protected Version schemaVersion() {
        return options.specVersion();
    }

    /**
     * CycloneDX Core populates the read-only specVersion only on parsing or serialization. Carry it
     * on the in-memory document too: the standalone library receives just this Bom and may
     * serialize it much later.
     */
    private static final class VersionedBom extends Bom {
        private final Version schema;

        private VersionedBom(@Nonnull Version schema) {
            this.schema = schema;
        }

        @Override
        public String getSpecVersion() {
            final String serialized = super.getSpecVersion();
            return serialized == null ? schema.getVersionString() : serialized;
        }
    }

    /** Names the software the document describes and states that its inventory is incomplete. */
    protected abstract void writeSubject(@Nonnull Bom bom, @Nonnull PackageURL subject);

    /** Adds the inventory, after the subject is written. */
    protected abstract void writeFindings(@Nonnull Bom bom);

    /**
     * Adds the behaviors of the findings, after them, where the version keeps behaviors. Called
     * only when behaviors are enabled and some were collected.
     *
     * @param behaviors the collected behaviors, never empty
     */
    protected abstract void writeBehaviors(
            @Nonnull Bom bom, @Nonnull Set<CryptoBehavior> behaviors);

    @Nonnull
    public final CBOMOptions getOptions() {
        return options;
    }

    /** Collects the behaviors of a finding, if this analysis opted in to them. */
    protected final void observeBehaviors(@Nonnull INode node) {
        if (options.behaviorsEnabled()) {
            behaviorCollector.observe(node);
        }
    }

    @Nonnull
    public final Bom getBom() {
        final Bom bom = new VersionedBom(schemaVersion());
        bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());

        // Name the scanner that produced the document.
        final Metadata metadata = new Metadata();
        metadata.setTimestamp(new Date());
        final ToolInformation scannerInfo = new ToolInformation();
        scannerInfo.setServices(List.of(scannerService()));
        metadata.setToolChoice(scannerInfo);

        // Source analysis reports what the code implements, which CycloneDX calls the build phase.
        final LifecycleChoice buildPhase = new LifecycleChoice();
        buildPhase.setPhase(LifecycleChoice.Phase.BUILD);
        final Lifecycles lifecycles = new Lifecycles();
        lifecycles.setLifecycleChoice(List.of(buildPhase));
        metadata.setLifecycles(lifecycles);
        bom.setMetadata(metadata);

        // Name the scanned software first, so that the findings and behaviors can refer to it.
        options.getSubject().ifPresent(subject -> writeSubject(bom, subject));
        writeFindings(bom);
        if (options.behaviorsEnabled()) {
            final Set<CryptoBehavior> behaviors = behaviorCollector.getBehaviors();
            if (!behaviors.isEmpty()) {
                writeBehaviors(bom, behaviors);
            }
        }
        return bom;
    }

    @Override
    public final void saveTo(@Nonnull File file) {
        final Bom bom = getBom();
        final BomJsonGenerator bomGenerator = BomGeneratorFactory.createJson(schemaVersion(), bom);
        try {
            final String bomString = bomGenerator.toJsonString();
            FileUtils.write(file, bomString, StandardCharsets.UTF_8, false);
        } catch (IOException e) {
            LOGGER.error("Could not write CBOM file: {}", e.getMessage());
        } catch (GeneratorException e) {
            LOGGER.error("Could not generate CBOM: {}", e.getMessage());
        }
    }

    @Nonnull
    private Service scannerService() {
        final Service scannerService = new Service();
        scannerService.setName(Constants.SCANNER_NAME);
        final OrganizationalEntity organization = new OrganizationalEntity();
        organization.setName(Constants.SCANNER_VENDOR);
        scannerService.setProvider(organization);
        try {
            final Properties properties = new Properties();
            properties.load(
                    this.getClass().getClassLoader().getResourceAsStream("plugin.properties"));
            scannerService.setVersion(properties.getProperty("plugin.version"));
        } catch (Exception e) {
            scannerService.setVersion("0.0.0");
        }
        return scannerService;
    }
}
