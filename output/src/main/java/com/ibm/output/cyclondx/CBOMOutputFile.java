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
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.IProperty;
import com.ibm.mapper.model.InitializationVectorLength;
import com.ibm.mapper.model.Key;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.NamedGroup;
import com.ibm.mapper.model.NonceLength;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.model.ParameterSetIdentifier;
import com.ibm.mapper.model.PasswordLength;
import com.ibm.mapper.model.Protocol;
import com.ibm.mapper.model.PublicKey;
import com.ibm.mapper.model.SaltLength;
import com.ibm.mapper.model.SecuredBy;
import com.ibm.mapper.model.collections.CipherSuiteCollection;
import com.ibm.mapper.model.functionality.Decapsulate;
import com.ibm.mapper.model.functionality.Decrypt;
import com.ibm.mapper.model.functionality.Digest;
import com.ibm.mapper.model.functionality.Encapsulate;
import com.ibm.mapper.model.functionality.Encrypt;
import com.ibm.mapper.model.functionality.Functionality;
import com.ibm.mapper.model.functionality.Generate;
import com.ibm.mapper.model.functionality.KeyDerivation;
import com.ibm.mapper.model.functionality.KeyGeneration;
import com.ibm.mapper.model.functionality.Sign;
import com.ibm.mapper.model.functionality.Tag;
import com.ibm.mapper.model.functionality.Verify;
import com.ibm.mapper.model.padding.OAEP;
import com.ibm.mapper.model.protocol.TLS;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.behavior.CryptoBehavior;
import com.ibm.output.cyclondx.builder.AlgorithmComponentBuilder;
import com.ibm.output.cyclondx.builder.CertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.ConfigurationComponentBuilder;
import com.ibm.output.cyclondx.builder.ProtocolComponentBuilder;
import com.ibm.output.cyclondx.builder.RelatedCryptoMaterialComponentBuilder;
import com.ibm.output.util.Utils;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.Version;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.BomReference;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Composition;
import org.cyclonedx.model.OrganizationalEntity;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.model.metadata.ToolInformation;

/** A CBOM in CycloneDX 1.6, built from the detected nodes with the component builders. */
public class CBOMOutputFile extends AbstractCBOMOutputFile {
    public static final String BEHAVIOR_PROPERTY_NAME = "cbomkit:behaviors";

    // The subject's reference, which behavior instances name as their actor. It stays the same
    // across releases, so that those instances keep their identifiers.
    private static final String SUBJECT_BOM_REF = "scanned-application";

    @Nonnull private final ComponentRegistry registry = new ComponentRegistry();

    /** An output file with {@link CBOMOptions#DEFAULT}; configure one with the factory. */
    public CBOMOutputFile() {
        this(CBOMOptions.DEFAULT);
    }

    CBOMOutputFile(@Nonnull CBOMOptions options) {
        super(options);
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
        } else if (node instanceof Certificate certificate) {
            createCertificateComponent(parentRef, certificate);
        } else if (node instanceof Protocol protocol) {
            createProtocolComponent(parentRef, protocol);
        } else if (node instanceof CipherSuite cipherSuite) {
            createCipherSuiteComponent(parentRef, cipherSuite);
        } else if (node instanceof Configuration configuration) {
            createConfigurationComponent(parentRef, configuration);
        } else if (node instanceof IProperty property && isRelatedCryptoMaterial(property)) {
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
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        final Component algorithm =
                AlgorithmComponentBuilder.create()
                        .algorithm(node)
                        .mode(children.get(Mode.class))
                        .curve(children.get(EllipticCurve.class))
                        .parameterSetIdentifier(
                                Utils.oneOf(
                                        children.get(KeyLength.class),
                                        children.get(DigestSize.class),
                                        children.get(ParameterSetIdentifier.class)))
                        .padding(Utils.oneOf(children.get(OAEP.class), children.get(Padding.class)))
                        .cryptoFunctions(
                                Utils.allExisting(
                                        children.get(Decapsulate.class),
                                        children.get(Decrypt.class),
                                        children.get(Digest.class),
                                        children.get(Encapsulate.class),
                                        children.get(Encrypt.class),
                                        children.get(Generate.class),
                                        children.get(KeyDerivation.class),
                                        children.get(KeyGeneration.class),
                                        children.get(Sign.class),
                                        children.get(Tag.class),
                                        children.get(Verify.class)))
                        .primitive(node)
                        .occurrences(createOccurrence(node.getDetectionContext()))
                        .oid(children.get(Oid.class))
                        .build();
        final Component kept = registry.register(parentRef, node, algorithm);
        addChildren(kept.getBomRef(), node);
        return kept.getBomRef();
    }

    private void createCertificateComponent(@Nullable String parentRef, @Nonnull Certificate node) {
        final Component certificate =
                CertificateComponentBuilder.create()
                        .certificate(node)
                        .occurrences(createOccurrence(node.getDetectionContext()))
                        .build();
        final Component kept = registry.register(parentRef, node, certificate);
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

    private static boolean isRelatedCryptoMaterial(@Nonnull IProperty node) {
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
        return RelatedCryptoMaterialComponentBuilder.create()
                .name(node)
                .size(Utils.oneOf(node.getChildren().get(KeyLength.class), node))
                .type(node)
                .keyMetadata(node)
                .occurrences(createOccurrence(node.getDetectionContext()))
                .build();
    }

    private void createProtocolComponent(@Nullable String parentRef, @Nonnull Protocol node) {
        final Map<Class<? extends INode>, INode> children = node.getChildren();
        final Component protocol =
                ProtocolComponentBuilder.create((ref, algorithm) ->
                                createAlgorithmComponent(
                                        registry.protocolRef(node.asString(), ref), algorithm))
                        .name(node)
                        .type(node)
                        .version(children.get(com.ibm.mapper.model.Version.class))
                        .cipherSuites(children.get(CipherSuiteCollection.class))
                        .occurrences(createProtocolOccurrence(node))
                        .build();
        final Component kept = registry.register(parentRef, node, protocol);
        addChildren(kept.getBomRef(), node);
        final List<String> refs = registry.dependencyRefs(kept);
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
                ConfigurationComponentBuilder.create()
                        .configuration(node)
                        .occurrences(createOccurrence(node.getDetectionContext()))
                        .build();
        final Component kept = registry.register(parentRef, node, configuration);
        node.getAssets().forEach(asset -> add(kept.getBomRef(), asset));
    }

    @Nonnull
    private Occurrence createProtocolOccurrence(@Nonnull Protocol protocol) {
        final Occurrence occurrence = createOccurrence(protocol.getDetectionContext());
        // CycloneDX 1.6 has no named-group field. Preserve the offer on the TLS occurrence.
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

    @Nonnull
    @Override
    protected Version schemaVersion() {
        return Version.VERSION_16;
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

        // CycloneDX 1.6 property values must be strings.
        return document.toString();
    }
}
