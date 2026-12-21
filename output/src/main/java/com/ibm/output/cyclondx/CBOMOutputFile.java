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
package com.ibm.output.cyclondx;

import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.github.packageurl.PackageURL;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.ContextualEvidence;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.IAsset;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.IProperty;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.NonceLength;
import com.ibm.mapper.model.PasswordLength;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.collections.CertificateChain;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.functionality.Functionality;
import com.ibm.mapper.model.material.AbstractCryptographyMaterial;
import com.ibm.mapper.model.material.DigestMaterial;
import com.ibm.mapper.model.material.SignatureMaterial;
import com.ibm.mapper.model.material.TokenMaterial;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.behavior.CryptoBehavior;
import com.ibm.output.cyclondx.builder.ProtocolComponentBuilder;
import com.ibm.output.util.Utils;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Composition;
import org.cyclonedx.model.OrganizationalEntity;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.model.metadata.ToolInformation;

/**
 * All 1.x reports share the traversal, component identities, evidence and dependency graph. The
 * selected {@link ComponentBuilders} supply the version-specific component properties.
 */
public class CBOMOutputFile extends AbstractCBOMOutputFile {
    public static final String BEHAVIOR_PROPERTY_NAME = "cbomkit:behaviors";

    // The subject's reference, which behavior instances name as their actor. It stays the same
    // across releases, so that those instances keep their identifiers.
    private static final String SUBJECT_BOM_REF = "scanned-application";

    @Nonnull private final ComponentRegistry registry = new ComponentRegistry();
    @Nonnull private final ComponentBuilders builders;

    /** An output file with {@link CBOMOptions#DEFAULT}; configure one with the factory. */
    public CBOMOutputFile() {
        this(CBOMOptions.DEFAULT);
    }

    CBOMOutputFile(@Nonnull CBOMOptions options) {
        super(options);
        this.builders = ComponentBuilders.BY_VERSION.get(options.specVersion());
    }

    @Override
    public void add(@Nonnull List<INode> nodes) {
        nodes.forEach(node -> add(null, node));
    }

    private void add(@Nullable String parentRef, @Nonnull INode node) {
        if (node instanceof Algorithm algorithm) {
            createAlgorithmComponent(parentRef, algorithm);
        } else if (node instanceof Key key) {
            createKeyComponent(parentRef, key);
        } else if (node instanceof AbstractCryptographyMaterial material) {
            createMaterialComponent(parentRef, material);
        } else if (node instanceof Certificate certificate) {
            createCertificateComponent(parentRef, certificate);
        } else if (node instanceof CertificateChain chain) {
            chain.getCollection()
                    .forEach(certificate -> createCertificateComponent(parentRef, certificate));
        } else if (node instanceof Protocol protocol) {
            createProtocolComponent(parentRef, protocol);
        } else if (node instanceof CipherSuite cipherSuite) {
            createCipherSuiteComponent(parentRef, cipherSuite);
        } else if (node instanceof Configuration configuration) {
            createConfigurationComponent(parentRef, configuration);
        } else if (node instanceof IProperty property && isReportedMaterialProperty(property)) {
            createRelatedCryptoMaterialComponent(parentRef, property);
        } else if (node instanceof ContextualEvidence evidence) {
            observeBehaviors(evidence);
        } else if (node.hasChildren()) {
            addChildren(parentRef, node);
        }
    }

    private void addChildren(@Nullable String parentRef, @Nonnull INode node) {
        for (INode child : node.getChildren().values()) {
            add(parentRef, child);
        }
    }

    @Nonnull
    private String createAlgorithmComponent(@Nullable String parentRef, @Nonnull Algorithm node) {
        // Observe every occurrence, including cipher-suite constituents, before merging.
        observeBehaviors(node);
        final Component algorithm =
                builders.algorithm()
                        .from(node)
                        .occurrences(createOccurrence(node.getDetectionContext()))
                        .build();
        final Component kept = registry.register(parentRef, node, algorithm);
        addChildren(kept.getBomRef(), node);
        return kept.getBomRef();
    }

    private void createCertificateComponent(@Nullable String parentRef, @Nonnull Certificate node) {
        final Component certificate =
                builders.certificate()
                        .certificate(node)
                        .occurrences(createOccurrence(node.getDetectionContext()))
                        .build();
        final Component kept = registry.register(parentRef, node, certificate);
        for (Certificate issuer : node.getIssuers()) {
            registry.addReference(kept, ReferenceType.ISSUER, issuer);
        }
        addCertificateChildren(kept, node);
    }

    private void addCertificateChildren(@Nonnull Component certificate, @Nonnull Certificate node) {
        final CertificateProperties properties =
                certificate.getCryptoProperties().getCertificateProperties();
        // UUID-only copies describe one occurrence. For a shared identity, a missing child
        // in a later occurrence must not erase a relationship already reported.
        if (node.getIdentity().isEmpty()) {
            properties.setSubjectPublicKeyRef(null);
            properties.setSignatureAlgorithmRef(null);
        }

        final Algorithm signature = node.getSignatureAlgorithm().orElse(null);
        for (INode child : node.getChildren().values()) {
            if (child instanceof PublicKey key) {
                addSubjectPublicKey(certificate.getBomRef(), properties, key);
            } else if (child == signature) {
                properties.setSignatureAlgorithmRef(
                        createAlgorithmComponent(certificate.getBomRef(), signature));
            } else {
                add(certificate.getBomRef(), child);
            }
        }
    }

    private void addSubjectPublicKey(
            @Nonnull String certificateRef,
            @Nonnull CertificateProperties properties,
            @Nonnull PublicKey key) {
        // A fresh key node for the same certificate contributes evidence to its original key.
        final String previousRef = properties.getSubjectPublicKeyRef();
        if (previousRef == null) {
            properties.setSubjectPublicKeyRef(createKeyComponent(certificateRef, key));
        } else {
            createKeyComponent(certificateRef, key, previousRef);
        }
    }

    @Nonnull
    private String createKeyComponent(@Nullable String parentRef, @Nonnull Key node) {
        return createKeyComponent(parentRef, node, node.getUuid().toString());
    }

    @Nonnull
    private String createKeyComponent(
            @Nullable String parentRef, @Nonnull Key node, @Nonnull String keyRef) {
        // Move functions to the primitive and share the key length with it.
        Utils.pushNodesDownToFirstMatch(node, IPrimitive.getKinds(), Functionality.getKinds());
        Utils.pushNodesDownToFirstMatch(
                node, IPrimitive.getKinds(), List.of(KeyLength.class), false);

        final Component key =
                registry.registerKey(parentRef, node, buildRelatedCryptoMaterial(node), keyRef);
        addKeyChildren(key, node);
        return key.getBomRef();
    }

    private void addKeyChildren(@Nonnull Component component, @Nonnull Key key) {
        final List<String> algorithmRefs = new ArrayList<>();
        for (INode child : key.getChildren().values()) {
            if (child instanceof Algorithm algorithm) {
                algorithmRefs.add(createAlgorithmComponent(component.getBomRef(), algorithm));
            } else if (child instanceof SecuredBy securedBy) {
                addSecuredBy(component, securedBy);
            } else {
                add(component.getBomRef(), child);
            }
        }

        // Only a single direct algorithm can identify the key.
        if (algorithmRefs.size() == 1) {
            component
                    .getCryptoProperties()
                    .getRelatedCryptoMaterialProperties()
                    .setAlgorithmRef(algorithmRefs.getFirst());
        }
    }

    private void addSecuredBy(@Nonnull Component component, @Nonnull SecuredBy node) {
        // The protecting algorithm becomes a dependency of the key, never its algorithmRef.
        final Algorithm algorithm = node.getAlgorithm().orElse(null);
        if (algorithm == null) {
            return;
        }
        final org.cyclonedx.model.component.crypto.SecuredBy securedBy =
                new org.cyclonedx.model.component.crypto.SecuredBy();
        securedBy.setAlgorithmRef(createAlgorithmComponent(component.getBomRef(), algorithm));
        // A separately reported KDF belongs to this key, not to every use of the cipher.
        node.getKdf().ifPresent(kdf -> add(component.getBomRef(), kdf));
        securedBy.setMechanism(node.getMechanism().orElse(null));
        component
                .getCryptoProperties()
                .getRelatedCryptoMaterialProperties()
                .setSecuredBy(securedBy);
    }

    private void createMaterialComponent(
            @Nullable String parentRef, @Nonnull AbstractCryptographyMaterial node) {
        final Component material = buildRelatedCryptoMaterial(node);
        // Resolve the algorithm before merging its single-valued reference. Each occurrence
        // contributes a dependency to the retained material, even if the references disagree.
        final Algorithm algorithm = node.getAlgorithm().orElse(null);
        if (algorithm != null) {
            final String ref =
                    registry.bomRefFor(
                            AssetType.RELATED_CRYPTO_MATERIAL,
                            material.getName(),
                            material.getBomRef());
            material.getCryptoProperties()
                    .getRelatedCryptoMaterialProperties()
                    .setAlgorithmRef(createAlgorithmComponent(ref, algorithm));
        }
        final Component kept = registry.register(parentRef, node, material);
        addMaterialReferences(kept, node);
    }

    /** Records each typed reference of the material. A new kind must map its own references. */
    private void addMaterialReferences(
            @Nonnull Component kept, @Nonnull AbstractCryptographyMaterial node) {
        switch (node) {
            case SignatureMaterial signature -> {
                addReferences(kept, ReferenceType.SIGNER, signature.getSigners());
                addReferences(kept, ReferenceType.DIGEST, signature.getDigests());
                addReferences(kept, ReferenceType.TIMESTAMP, signature.getTimestamps());
            }
            case TokenMaterial token -> {
                addReferences(kept, ReferenceType.DIGEST, token.getMessageImprints());
                addReferences(kept, ReferenceType.SIGNATURE, token.getSignatures());
            }
            case DigestMaterial digest -> {
                // A digest refers to nothing.
            }
        }
    }

    private void addReferences(
            @Nonnull Component kept,
            @Nonnull ReferenceType type,
            @Nonnull List<? extends IAsset> targets) {
        targets.forEach(target -> registry.addReference(kept, type, target));
    }

    private static boolean isReportedMaterialProperty(@Nonnull IProperty node) {
        return node instanceof SaltLength
                || node instanceof PasswordLength
                || node instanceof InitializationVectorLength
                || node instanceof NonceLength
                || node instanceof Credential;
    }

    private void createRelatedCryptoMaterialComponent(
            @Nullable String parentRef, @Nonnull IProperty node) {
        final Component kept = registry.register(parentRef, node, buildRelatedCryptoMaterial(node));
        addChildren(kept.getBomRef(), node);
    }

    @Nonnull
    private Component buildRelatedCryptoMaterial(@Nonnull ILocatedNode node) {
        return builders.material()
                .from(node)
                .occurrences(createOccurrence(node.getDetectionContext()))
                .build();
    }

    private void createProtocolComponent(@Nullable String parentRef, @Nonnull Protocol node) {
        final String name = ProtocolComponentBuilder.nameOf(node);
        final Component protocol =
                builders.protocol((ref, algorithm) ->
                                createAlgorithmComponent(
                                        registry.bomRefFor(AssetType.PROTOCOL, name, ref),
                                        algorithm))
                        .from(node)
                        .occurrences(createProtocolOccurrence(node))
                        .build();
        final Component kept = registry.register(parentRef, node, protocol);
        node.hasChildOfType(NamedGroup.class)
                .ifPresent(group -> registry.addNamedGroup(kept, group.asString()));
        addChildren(kept.getBomRef(), node);
        final List<String> refs = registry.dependenciesOf(kept);
        if (!refs.isEmpty()) {
            kept.getCryptoProperties().getProtocolProperties().setCryptoRefArray(refs);
        }
    }

    private void createCipherSuiteComponent(@Nullable String parentRef, @Nonnull CipherSuite node) {
        final TLS tls = new TLS(node.getDetectionContext());
        tls.put(new CipherSuiteCollection(List.of(node)));
        createProtocolComponent(parentRef, tls);
    }

    private void createConfigurationComponent(
            @Nullable String parentRef, @Nonnull Configuration node) {
        final Component configuration =
                builders.configuration()
                        .configuration(node)
                        .occurrences(createOccurrence(node.getDetectionContext()))
                        .build();
        final Component kept = registry.register(parentRef, node, configuration);
        node.getAssets().forEach(asset -> add(kept.getBomRef(), asset));
    }

    @Nonnull
    private Occurrence createProtocolOccurrence(@Nonnull Protocol protocol) {
        final Occurrence occurrence = createOccurrence(protocol.getDetectionContext());
        // 1.6 has no named-group field, so preserve the offer on the TLS occurrence. 1.7 also
        // states it as tlsGroups.
        protocol.hasChildOfType(NamedGroup.class)
                .ifPresent(group -> occurrence.setAdditionalContext(group.asString()));
        return occurrence;
    }

    @Nonnull
    private Occurrence createOccurrence(@Nonnull DetectionLocation detectionLocation) {
        final Occurrence occurrence = new Occurrence();
        occurrence.setLocation(evidencePath(detectionLocation));
        occurrence.setLine(detectionLocation.lineNumber());
        occurrence.setOffset(detectionLocation.offSet());
        if (!detectionLocation.keywords().isEmpty()) {
            occurrence.setAdditionalContext(detectionLocation.keywords().getFirst());
        }
        return occurrence;
    }

    @Override
    protected void writeTool(@Nonnull Bom bom, @Nonnull CBOMOptions.Tool tool) {
        final OrganizationalEntity provider = new OrganizationalEntity();
        provider.setName(tool.vendor());
        final Service service = new Service();
        service.setProvider(provider);
        service.setName(tool.name());
        service.setVersion(tool.version());
        final ToolInformation tools = new ToolInformation();
        tools.setServices(List.of(service));
        bom.getMetadata().setToolChoice(tools);
    }

    /**
     * Writes the subject to {@code metadata.component}, with the subject type, and states the
     * coverage of its inventory as an incomplete composition of it.
     */
    @Override
    protected void writeSubject(@Nonnull Bom bom, @Nonnull PackageURL subject) {
        // Name the subject with the coordinates of its package URL.
        final Component application = new Component();
        application.setType(Component.Type.APPLICATION);
        application.setBomRef(SUBJECT_BOM_REF);
        application.setGroup(subject.getNamespace());
        application.setName(subject.getName());
        application.setVersion(subject.getVersion());
        application.setPurl(subject.canonicalize());
        application.setProperties(
                new ArrayList<>(
                        List.of(new Property(SUBJECT_TYPE_PROPERTY, SUBJECT_TYPE_PRODUCT))));
        bom.getMetadata().setComponent(application);

        // An incomplete inventory, which the profiles read as coverage 'partial'.
        final Composition inventory = new Composition();
        inventory.setAggregate(Composition.Aggregate.INCOMPLETE);
        inventory.addAssembly(new BomReference(SUBJECT_BOM_REF));
        bom.setCompositions(new ArrayList<>(List.of(inventory)));
    }

    @Override
    protected void writeFindings(@Nonnull Bom bom) {
        registry.writeTo(bom);
        builders.finish(bom.getComponents(), registry);
    }

    /**
     * Writes the behaviors as one {@value #BEHAVIOR_PROPERTY_NAME} property on {@code
     * metadata.component}, with the subject as the actor of each, following the draft CycloneDX 2.0
     * behavior container. Without a subject, the actor is a placeholder application.
     */
    @Override
    protected void writeBehaviors(@Nonnull Bom bom, @Nonnull Set<CryptoBehavior> behaviors) {
        Component actor = bom.getMetadata().getComponent();
        if (actor == null) {
            actor = new Component();
            actor.setType(Component.Type.APPLICATION);
            actor.setBomRef(SUBJECT_BOM_REF);
            actor.setName(SUBJECT_BOM_REF);
            bom.getMetadata().setComponent(actor);
        }
        actor.addProperty(
                new Property(BEHAVIOR_PROPERTY_NAME, behaviorJson(actor.getBomRef(), behaviors)));
    }

    @Nonnull
    private static String behaviorJson(
            @Nonnull String actorRef, @Nonnull Set<CryptoBehavior> behaviors) {
        // Write one instance per behavior, in a stable order.
        final ObjectNode document = JsonNodeFactory.instance.objectNode();
        final ArrayNode instances = document.putArray("instances");
        behaviors.stream()
                .map(CryptoBehavior::fullId)
                .sorted()
                .forEach(behavior -> {
                    // Keep the instance ID stable for the same actor and behavior.
                    final UUID instanceId =
                            UUID.nameUUIDFromBytes(
                                    (actorRef + "\n" + behavior).getBytes(StandardCharsets.UTF_8));
                    final ObjectNode instance = instances.addObject();
                    instance.put("bom-ref", "urn:cbomkit:behavior:" + instanceId);
                    instance.put("behavior", behavior);
                    instance.putArray("actors").add(actorRef);
                });

        // CycloneDX property values must be strings.
        return document.toString();
    }
}
