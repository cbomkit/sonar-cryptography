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

import com.ibm.engine.language.EvidencePath;
import com.ibm.mapper.model.Algorithm;
import com.ibm.mapper.model.Certificate;
import com.ibm.mapper.model.CipherSuite;
import com.ibm.mapper.model.Configuration;
import com.ibm.mapper.model.ContextualEvidence;
import com.ibm.mapper.model.Credential;
import com.ibm.mapper.model.DigestSize;
import com.ibm.mapper.model.EllipticCurve;
import com.ibm.mapper.model.IAsset;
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
import com.ibm.mapper.model.SaltLength;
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
import com.ibm.output.Constants;
import com.ibm.output.IOutputFile;
import com.ibm.output.behavior.BehaviorCollector;
import com.ibm.output.cyclondx.builder.AlgorithmComponentBuilder;
import com.ibm.output.cyclondx.builder.CertificateComponentBuilder;
import com.ibm.output.cyclondx.builder.ConfigurationComponentBuilder;
import com.ibm.output.cyclondx.builder.ProtocolComponentBuilder;
import com.ibm.output.cyclondx.builder.RelatedCryptoMaterialComponentBuilder;
import com.ibm.output.util.Utils;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Properties;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.apache.commons.io.FileUtils;
import org.cyclonedx.Version;
import org.cyclonedx.exception.GeneratorException;
import org.cyclonedx.generators.BomGeneratorFactory;
import org.cyclonedx.generators.json.BomJsonGenerator;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Dependency;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.Metadata;
import org.cyclonedx.model.OrganizationalEntity;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.Service;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.data.ComponentData;
import org.cyclonedx.model.component.data.Content;
import org.cyclonedx.model.component.evidence.Occurrence;
import org.cyclonedx.model.metadata.ToolInformation;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

public class CBOMOutputFile implements IOutputFile {
    private static final Logger LOGGER = LoggerFactory.getLogger(CBOMOutputFile.class);
    private static final Version schema = Version.VERSION_16;

    @Nonnull private final Map<String, Component> components;
    @Nonnull private final Map<String, Dependency> dependencies;

    private final boolean behaviorsEnabled;
    @Nonnull private final BehaviorCollector behaviorCollector = new BehaviorCollector();
    @Nonnull private final LibraryRangeProperties libraryRanges = new LibraryRangeProperties();

    public CBOMOutputFile() {
        this(false);
    }

    public CBOMOutputFile(boolean behaviorsEnabled) {
        this.behaviorsEnabled = behaviorsEnabled;
        this.components = new HashMap<>();
        this.dependencies = new HashMap<>();
    }

    @Override
    public void add(@Nonnull List<INode> nodes) {
        add(null, nodes);
    }

    private void add(@Nullable final String parentBomRef, @Nonnull List<INode> nodes) {
        nodes.forEach(node -> {
            // switch for asset
            if (node instanceof Algorithm algorithm) {
                createAlgorithmComponent(parentBomRef, algorithm);
            } else if (node instanceof Key key) {
                createKeyComponent(parentBomRef, key);
            } else if (node instanceof Certificate certificate) {
                createCertificateComponent(parentBomRef, certificate);
            } else if (node instanceof Protocol protocol) {
                createProtocolComponent(parentBomRef, protocol);
            } else if (node instanceof CipherSuite cipherSuite) {
                createCipherSuiteComponent(parentBomRef, cipherSuite);
            } else if (node instanceof Configuration configuration) {
                createConfigurationComponent(parentBomRef, configuration);
            } else if (node instanceof SaltLength
                    || node instanceof PasswordLength
                    || node instanceof InitializationVectorLength
                    || node instanceof NonceLength
                    || node instanceof Credential) {
                final IProperty property = (IProperty) node;
                createRelatedCryptoMaterialComponent(parentBomRef, property);
            } else if (node instanceof ContextualEvidence evidence) {
                if (behaviorsEnabled) {
                    this.behaviorCollector.observe(evidence);
                }
            } else if (node.hasChildren()) {
                add(parentBomRef, node.getChildren().values().stream().toList());
            }
        });
    }

    @Nullable private String createAlgorithmComponent(
            @Nullable String parentBomRef, @Nonnull Algorithm node) {
        // Observe opted-in behaviors on every algorithm path, including cipher-suite constituents.
        if (behaviorsEnabled) {
            this.behaviorCollector.observe(node);
        }

        // Build the inventory component independently of experimental behavior annotations.
        Map<Class<? extends INode>, INode> children = node.getChildren();
        Component algorithm =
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
                        .occurrences(createOccurrenceForm(node.getDetectionContext()))
                        .oid(children.get(Oid.class))
                        .build();
        final Optional<String> optionalId = getIdentifierFunction().apply(algorithm);
        if (optionalId.isEmpty()) {
            return null;
        }
        addComponentAndDependencies(algorithm, optionalId.get(), parentBomRef, node);
        return this.components.get(optionalId.get()).getBomRef();
    }

    @Nullable private String createKeyComponent(@Nullable String parentBomRef, @Nonnull Key node) {
        // if functionality nodes are placed under the key node,
        // they will be moved under the corresponding primitive node.
        Utils.pushNodesDownToFirstMatch(node, IPrimitive.getKinds(), Functionality.getKinds());
        // if a key length is defined under the key node, this function makes sure that the
        // underlying primitive
        // will get the same key length associated.
        Utils.pushNodesDownToFirstMatch(
                node, IPrimitive.getKinds(), List.of(KeyLength.class), false);

        return createRelatedCryptoMaterialComponent(parentBomRef, node);
    }

    private void createCertificateComponent(
            @Nullable String parentBomRef, @Nonnull Certificate node) {
        // Build the certificate's metadata and evidence with its dedicated asset builder.
        Component certificate =
                CertificateComponentBuilder.create()
                        .certificate(node)
                        .occurrences(createOccurrenceForm(node.getDetectionContext()))
                        .build();

        // Register the component before resolving its linked assets to canonical references.
        final Optional<String> optionalId = getIdentifierFunction().apply(certificate);
        if (optionalId.isEmpty()) {
            return;
        }
        addComponentAndDependencies(certificate, optionalId.get(), parentBomRef, node);
    }

    private void createProtocolComponent(@Nullable String parentBomRef, @Nonnull Protocol node) {
        // A protocol merges into the one already reported under its name, so its suites'
        // algorithms belong under that component's reference rather than a discarded one.
        final Component reported = this.components.get(node.asString());
        Map<Class<? extends INode>, INode> children = node.getChildren();
        Component protocol =
                ProtocolComponentBuilder.create((ref, algorithm) ->
                                createAlgorithmComponent(
                                        reported == null ? ref : reported.getBomRef(), algorithm))
                        .name(node)
                        .type(node)
                        .version(children.get(com.ibm.mapper.model.Version.class))
                        .cipherSuites(children.get(CipherSuiteCollection.class))
                        .occurrences(createProtocolOccurrence(node))
                        .build();
        final Optional<String> optionalId = getIdentifierFunction().apply(protocol);
        if (optionalId.isEmpty()) {
            return;
        }
        addComponentAndDependencies(protocol, optionalId.get(), parentBomRef, node);

        final Component kept = this.components.get(optionalId.get());
        Dependency protocolDependency = dependencies.get(kept.getBomRef());
        if (protocolDependency != null) {
            List<String> cryptoRefs =
                    protocolDependency.getDependencies().stream().map(Dependency::getRef).toList();
            kept.getCryptoProperties().getProtocolProperties().setCryptoRefArray(cryptoRefs);
        }
    }

    private void createCipherSuiteComponent(
            @Nullable String parentBomRef, @Nonnull CipherSuite node) {
        final TLS tls = new TLS(node.getDetectionContext());
        tls.put(new CipherSuiteCollection(List.of(node)));
        createProtocolComponent(parentBomRef, tls);
    }

    private void createConfigurationComponent(
            @Nullable String parentBomRef, @Nonnull Configuration node) {
        Component configuration =
                ConfigurationComponentBuilder.create()
                        .configuration(node)
                        .occurrences(createOccurrenceForm(node.getDetectionContext()))
                        .build();

        // Key the configuration by its path apart from asset names, which a path could equal.
        addComponentAndDependencies(
                configuration, "configuration:" + node.asString(), parentBomRef, node);
    }

    @Nullable private String createRelatedCryptoMaterialComponent(
            @Nullable String parentBomRef, @Nonnull INode node) {
        Map<Class<? extends INode>, INode> children = node.getChildren();
        final DetectionLocation detectionLocation;
        if (node instanceof IProperty property) {
            detectionLocation = property.getDetectionContext();
        } else if (node instanceof IAsset iAsset) {
            detectionLocation = iAsset.getDetectionContext();
        } else {
            return null;
        }
        Component rcm =
                RelatedCryptoMaterialComponentBuilder.create()
                        .name(node)
                        .size(Utils.oneOf(children.get(KeyLength.class), node))
                        .type(node)
                        .keyMetadata(node)
                        .occurrences(createOccurrenceForm(detectionLocation))
                        .build();
        final Optional<String> optionalId = getIdentifierFunction().apply(rcm);
        if (optionalId.isEmpty()) {
            return null;
        }
        addComponentAndDependencies(rcm, optionalId.get(), parentBomRef, node);
        return this.components.get(optionalId.get()).getBomRef();
    }

    /**
     * Merges the crypto properties of {@code incoming} into {@code kept}, which share a name.
     *
     * <p>{@code cryptoFunctions} become the union, since together the occurrences perform every
     * function any of them performs, and so do a protocol's cipher suites and crypto references. A
     * single-valued property is kept only if both state the same value and is cleared otherwise. A
     * cleared value never comes back, so the result does not depend on the order of the detections.
     * Nothing is shared with {@code incoming}.
     */
    static void mergeCryptoProperties(@Nonnull Component kept, @Nonnull Component incoming) {
        final CryptoProperties from = incoming.getCryptoProperties();
        CryptoProperties into = kept.getCryptoProperties();
        if (into == null) {
            if (from == null) {
                return;
            }
            into = new CryptoProperties();
            into.setAssetType(from.getAssetType());
            kept.setCryptoProperties(into);
        } else if (from != null && from.getAssetType() != into.getAssetType()) {
            // different kinds of asset under one name: nothing to compare
            return;
        }
        if (into.getAssetType() == AssetType.PROTOCOL) {
            mergeProtocolProperties(into, from);
            return;
        }
        if (into.getAssetType() != AssetType.ALGORITHM) {
            return;
        }
        into.setOid(
                from == null || !Objects.equals(into.getOid(), from.getOid())
                        ? null
                        : into.getOid());

        final AlgorithmProperties source = from == null ? null : from.getAlgorithmProperties();
        final AlgorithmProperties target = into.getAlgorithmProperties();
        final List<CryptoFunction> functions =
                union(
                        target == null ? null : target.getCryptoFunctions(),
                        source == null ? null : source.getCryptoFunctions());
        if (target == null) {
            // every single-valued property is cleared, so only the functions are left
            if (functions != null) {
                final AlgorithmProperties merged = new AlgorithmProperties();
                merged.setCryptoFunctions(functions);
                into.setAlgorithmProperties(merged);
            }
            return;
        }
        target.setCryptoFunctions(functions);
        target.setPrimitive(agreed(target, source, AlgorithmProperties::getPrimitive));
        target.setParameterSetIdentifier(
                agreed(target, source, AlgorithmProperties::getParameterSetIdentifier));
        target.setCurve(agreed(target, source, AlgorithmProperties::getCurve));
        target.setExecutionEnvironment(
                agreed(target, source, AlgorithmProperties::getExecutionEnvironment));
        target.setImplementationPlatform(
                agreed(target, source, AlgorithmProperties::getImplementationPlatform));
        target.setMode(agreed(target, source, AlgorithmProperties::getMode));
        target.setPadding(agreed(target, source, AlgorithmProperties::getPadding));
        target.setClassicalSecurityLevel(
                agreed(target, source, AlgorithmProperties::getClassicalSecurityLevel));
        target.setNistQuantumSecurityLevel(
                agreed(target, source, AlgorithmProperties::getNistQuantumSecurityLevel));
    }

    /** The value both state, or {@code null} if either lacks it or they differ. */
    @Nullable private static <T> T agreed(
            @Nonnull AlgorithmProperties target,
            @Nullable AlgorithmProperties source,
            @Nonnull Function<AlgorithmProperties, T> property) {
        if (source == null) {
            return null;
        }
        final T value = property.apply(target);
        return Objects.equals(value, property.apply(source)) ? value : null;
    }

    private static void mergeProtocolProperties(
            @Nonnull CryptoProperties into, @Nullable CryptoProperties from) {
        final ProtocolProperties source = from == null ? null : from.getProtocolProperties();
        ProtocolProperties target = into.getProtocolProperties();
        if (target == null) {
            // every single-valued property is cleared, so only the lists are left
            target = new ProtocolProperties();
            into.setProtocolProperties(target);
        } else if (source == null) {
            target.setType(null);
            target.setVersion(null);
        } else {
            target.setType(
                    Objects.equals(target.getType(), source.getType()) ? target.getType() : null);
            target.setVersion(
                    Objects.equals(target.getVersion(), source.getVersion())
                            ? target.getVersion()
                            : null);
        }
        target.setCipherSuites(
                unionCipherSuites(
                        target.getCipherSuites(),
                        source == null ? null : source.getCipherSuites()));
        target.setCryptoRefArray(
                union(
                        target.getCryptoRefArray(),
                        source == null ? null : source.getCryptoRefArray()));
    }

    /** Cipher suites by name in order of first appearance, each with the union of its lists. */
    @Nullable private static List<org.cyclonedx.model.component.crypto.CipherSuite> unionCipherSuites(
            @Nullable List<org.cyclonedx.model.component.crypto.CipherSuite> first,
            @Nullable List<org.cyclonedx.model.component.crypto.CipherSuite> second) {
        final Map<String, org.cyclonedx.model.component.crypto.CipherSuite> byName =
                new LinkedHashMap<>();
        Stream.concat(
                        first == null ? Stream.empty() : first.stream(),
                        second == null ? Stream.empty() : second.stream())
                .forEach(suite -> {
                    final org.cyclonedx.model.component.crypto.CipherSuite merged =
                            byName.computeIfAbsent(
                                    suite.getName(),
                                    name -> {
                                        final org.cyclonedx.model.component.crypto.CipherSuite
                                                copy =
                                                        new org.cyclonedx.model.component.crypto
                                                                .CipherSuite();
                                        copy.setName(name);
                                        return copy;
                                    });
                    merged.setAlgorithms(union(merged.getAlgorithms(), suite.getAlgorithms()));
                    merged.setIdentifiers(union(merged.getIdentifiers(), suite.getIdentifiers()));
                });
        return byName.isEmpty() ? null : new ArrayList<>(byName.values());
    }

    /**
     * Merges the configuration data of {@code incoming} into {@code kept}, which share a file.
     *
     * <p>An entry of the same format gains the settings it lacks, in order, and an entry of another
     * format is added. Nothing is shared with {@code incoming}.
     */
    private static void mergeData(@Nonnull Component kept, @Nonnull Component incoming) {
        if (incoming.getData() == null) {
            return;
        }
        final List<ComponentData> merged =
                kept.getData() == null ? new ArrayList<>() : new ArrayList<>(kept.getData());
        for (ComponentData data : incoming.getData()) {
            final ComponentData same =
                    merged.stream()
                            .filter(d -> Objects.equals(d.getType(), data.getType()))
                            .filter(d -> Objects.equals(d.getName(), data.getName()))
                            .findFirst()
                            .orElse(null);
            final List<Property> properties =
                    data.getContents() == null ? null : data.getContents().getProperties();
            if (same == null) {
                final ComponentData copy = new ComponentData();
                copy.setType(data.getType());
                copy.setName(data.getName());
                merged.add(copy);
                setContentProperties(copy, union(null, properties));
            } else {
                setContentProperties(
                        same,
                        union(
                                same.getContents() == null
                                        ? null
                                        : same.getContents().getProperties(),
                                properties));
            }
        }
        kept.setData(merged);
    }

    private static void setContentProperties(
            @Nonnull ComponentData data, @Nullable List<Property> properties) {
        if (properties == null) {
            data.setContents(null);
            return;
        }
        final Content contents = new Content();
        contents.setProperties(properties);
        data.setContents(contents);
    }

    /** Union in order of first appearance; {@code null} if empty, so the field stays absent. */
    @Nullable private static <T> List<T> union(@Nullable List<T> first, @Nullable List<T> second) {
        final List<T> result = new ArrayList<>();
        Stream.concat(
                        first == null ? Stream.empty() : first.stream(),
                        second == null ? Stream.empty() : second.stream())
                .filter(value -> !result.contains(value))
                .forEach(result::add);
        return result.isEmpty() ? null : result;
    }

    private static void mergeOccurrences(@Nonnull Component kept, @Nonnull Component incoming) {
        if (incoming.getEvidence() == null) {
            return;
        }
        if (kept.getEvidence() == null) {
            kept.setEvidence(incoming.getEvidence());
            return;
        }
        final List<Occurrence> merged =
                Stream.concat(
                                kept.getEvidence().getOccurrences().stream(),
                                incoming.getEvidence().getOccurrences().stream())
                        .filter(
                                com.ibm.output.cyclondx.builder.Utils.distinctByKey(o ->
                                        o.getLocation()
                                                + " "
                                                + o.getLine()
                                                + " "
                                                + o.getOffset()
                                                + " "
                                                + o.getAdditionalContext()
                                                + " "))
                        .toList();
        kept.getEvidence().setOccurrences(merged);
    }

    private void addComponentAndDependencies(
            @Nonnull final Component component,
            @Nonnull String componentId,
            @Nullable String parentBomRef,
            @Nonnull INode node) {
        if (node instanceof ILocatedNode located) {
            libraryRanges.observe(componentId, located.getDetectionContext());
        }
        if (components.get(componentId) == null) {
            this.components.putIfAbsent(componentId, component);
        } else {
            this.components.computeIfPresent(
                    componentId,
                    (id, kept) -> {
                        mergeOccurrences(kept, component);
                        mergeCryptoProperties(kept, component);
                        mergeData(kept, component);
                        return kept;
                    });
        }

        Component componentIdentify = this.components.get(componentId);
        if (parentBomRef != null) {
            Dependency newDependency = new Dependency(componentIdentify.getBomRef());
            if (dependencies.get(parentBomRef) == null) {
                Dependency parent = new Dependency(parentBomRef);
                parent.addDependency(newDependency);
                this.dependencies.putIfAbsent(parentBomRef, parent);
            } else {
                this.dependencies.computeIfPresent(
                        parentBomRef,
                        (s, d) -> {
                            d.addDependency(newDependency);
                            return d;
                        });
            }
        }

        if (node instanceof Certificate certificate) {
            addCertificateChildren(componentIdentify, certificate);
        } else if (node instanceof Key key) {
            addKeyChildren(componentIdentify, key);
        } else if (node instanceof Configuration configuration) {
            add(componentIdentify.getBomRef(), configuration.getAssets());
        } else if (node.hasChildren()) {
            add(componentIdentify.getBomRef(), node.getChildren().values().stream().toList());
        }
    }

    private void addCertificateChildren(@Nonnull Component component, @Nonnull Certificate node) {
        // Resolve the two roles independently against the components retained after merging.
        CertificateProperties properties =
                component.getCryptoProperties().getCertificateProperties();
        properties.setSubjectPublicKeyRef(
                node.getSubjectPublicKey()
                        .map(key -> createKeyComponent(component.getBomRef(), key))
                        .orElse(null));
        properties.setSignatureAlgorithmRef(
                node.getSignatureAlgorithm()
                        .map(algorithm ->
                                createAlgorithmComponent(component.getBomRef(), algorithm))
                        .orElse(null));

        // Preserve other supplied evidence without emitting either relationship a second time.
        for (INode child : node.getChildren().values()) {
            if (child != node.getSubjectPublicKey().orElse(null)
                    && child != node.getSignatureAlgorithm().orElse(null)) {
                add(component.getBomRef(), List.of(child));
            }
        }
    }

    private void addKeyChildren(@Nonnull Component component, @Nonnull Key key) {
        // Emit each child once and retain the canonical references used by the dependency graph.
        List<String> algorithmRefs = new ArrayList<>();
        for (INode child : key.getChildren().values()) {
            if (child instanceof Algorithm algorithm) {
                String ref = createAlgorithmComponent(component.getBomRef(), algorithm);
                if (ref != null) {
                    algorithmRefs.add(ref);
                }
            } else {
                add(component.getBomRef(), List.of(child));
            }
        }

        // Only a single direct key algorithm can identify the key; never infer one from its
        // context.
        if (algorithmRefs.size() == 1) {
            component
                    .getCryptoProperties()
                    .getRelatedCryptoMaterialProperties()
                    .setAlgorithmRef(algorithmRefs.getFirst());
        }
    }

    /** Apply the project root once all modules have contributed their findings. */
    public void relativizeEvidence(@Nonnull Path projectDirectory) {
        components
                .values()
                .forEach(component -> relativizeOccurrences(projectDirectory, component));
    }

    /** Leave already-relative and non-file locations as supplied by the caller. */
    public static void relativizeOccurrences(
            @Nonnull Path projectDirectory, @Nonnull Component component) {
        Evidence evidence = component.getEvidence();
        if (evidence == null || evidence.getOccurrences() == null) {
            return;
        }
        for (Occurrence occurrence : evidence.getOccurrences()) {
            String location = occurrence.getLocation();
            if (location == null) {
                continue;
            }
            try {
                Path file = Path.of(location);
                if (file.isAbsolute()) {
                    occurrence.setLocation(EvidencePath.relativeTo(projectDirectory, file));
                }
            } catch (InvalidPathException ignored) {
                // An externally supplied occurrence need not be a local file.
            }
        }
    }

    @Nonnull
    public Bom getBom() {
        final Bom bom = new Bom();
        bom.setSerialNumber("urn:uuid:" + UUID.randomUUID());
        // add metadata
        final Metadata metadata = new Metadata();
        metadata.setTimestamp(new Date());
        // add scanner to metadata
        final ToolInformation scannerInfo = new ToolInformation();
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
        scannerInfo.setServices(List.of(scannerService));
        metadata.setToolChoice(scannerInfo);

        // Attach security behavior instances only when this analysis opted in.
        if (behaviorsEnabled) {
            BehaviorMetadataWriter.attachIfPresent(metadata, this.behaviorCollector.getBehaviors());
        }

        bom.setMetadata(metadata);
        this.components.forEach(libraryRanges::writeTo);
        bom.setComponents(new ArrayList<>(this.components.values()));
        bom.setDependencies(new ArrayList<>(this.dependencies.values()));
        return bom;
    }

    @Override
    public void saveTo(@Nonnull File file) {
        final Bom bom = getBom();
        final BomJsonGenerator bomGenerator = BomGeneratorFactory.createJson(schema, bom);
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
    private Function<Component, Optional<String>> getIdentifierFunction() {
        return (component -> Optional.ofNullable(component.getName()));
    }

    @Nonnull
    private Occurrence createProtocolOccurrence(@Nonnull Protocol protocol) {
        final Occurrence occurrence = createOccurrenceForm(protocol.getDetectionContext());
        // CycloneDX 1.6 has no named-group field. Preserve the offer on the TLS occurrence.
        protocol.hasChildOfType(NamedGroup.class)
                .ifPresent(group -> occurrence.setAdditionalContext(group.asString()));
        return occurrence;
    }

    @Nonnull
    private Occurrence createOccurrenceForm(@Nonnull DetectionLocation detectionLocation) {
        final Occurrence occurrence = new Occurrence();
        occurrence.setLocation(detectionLocation.filePath());
        occurrence.setLine(detectionLocation.lineNumber());
        occurrence.setOffset(detectionLocation.offSet());
        if (!detectionLocation.keywords().isEmpty()) {
            occurrence.setAdditionalContext(detectionLocation.keywords().get(0));
        }
        return occurrence;
    }
}
