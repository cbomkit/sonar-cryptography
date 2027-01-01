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

import com.ibm.output.cyclondx.CryptoProperties17MixIn.CertificateProperties17;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.Extension;
import com.ibm.output.cyclondx.CryptoProperties17MixIn.RelatedCryptoMaterialProperties17;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Function;
import java.util.stream.Stream;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;
import org.cyclonedx.model.Component;
import org.cyclonedx.model.Evidence;
import org.cyclonedx.model.Property;
import org.cyclonedx.model.component.crypto.AlgorithmProperties;
import org.cyclonedx.model.component.crypto.CertificateProperties;
import org.cyclonedx.model.component.crypto.CipherSuite;
import org.cyclonedx.model.component.crypto.CryptoProperties;
import org.cyclonedx.model.component.crypto.ProtocolProperties;
import org.cyclonedx.model.component.crypto.RelatedCryptoMaterialProperties;
import org.cyclonedx.model.component.crypto.enums.AssetType;
import org.cyclonedx.model.component.crypto.enums.CryptoFunction;
import org.cyclonedx.model.component.crypto.enums.Primitive;
import org.cyclonedx.model.component.crypto.enums.RelatedCryptoMaterialType;
import org.cyclonedx.model.component.data.ComponentData;
import org.cyclonedx.model.component.data.Content;
import org.cyclonedx.model.component.evidence.Occurrence;

/** Combines findings within one report, keeping the original BOM references and relationships. */
final class ComponentMerger {
    private record Conflict(String bomRef, String field) {}

    // A missing value can be filled later. A value removed after disagreement cannot.
    private final Set<Conflict> conflicts = new HashSet<>();

    // Occurrences kept per component, so a merge checks for duplicates in constant time.
    private record OccurrenceIndex(List<Occurrence> list, Set<Occurrence> seen) {}

    private final Map<Component, OccurrenceIndex> occurrences = new IdentityHashMap<>();

    @Nonnull
    Component merge(@Nonnull Component kept, @Nonnull Component incoming) {
        mergeOccurrences(kept, incoming);
        if (incoming.getProperties() != null) {
            kept.setProperties(union(kept.getProperties(), incoming.getProperties()));
        }
        mergeCryptoProperties(kept, incoming);
        mergeData(kept, incoming);
        return kept;
    }

    /** Decoded material has intrinsic facts that can vary independently across occurrences. */
    @Nonnull
    Component mergeMaterial(@Nonnull Component kept, @Nonnull Component incoming) {
        merge(kept, incoming);
        final String ref = kept.getBomRef();
        final RelatedCryptoMaterialProperties target =
                kept.getCryptoProperties().getRelatedCryptoMaterialProperties();
        final RelatedCryptoMaterialProperties source =
                incoming.getCryptoProperties().getRelatedCryptoMaterialProperties();
        target.setSize(mergeFact(ref, "size", target.getSize(), source.getSize()));
        target.setFormat(mergeFact(ref, "format", target.getFormat(), source.getFormat()));
        target.setAlgorithmRef(
                mergeFact(ref, "algorithmRef", target.getAlgorithmRef(), source.getAlgorithmRef()));
        return kept;
    }

    private void mergeOccurrences(@Nonnull Component kept, @Nonnull Component incoming) {
        if (incoming.getEvidence() == null) {
            return;
        }
        if (kept.getEvidence() == null) {
            kept.setEvidence(incoming.getEvidence());
            return;
        }

        // Index the kept occurrences once, and again only if something replaced their list.
        final Evidence evidence = kept.getEvidence();
        OccurrenceIndex index = occurrences.get(kept);
        if (index == null || index.list() != evidence.getOccurrences()) {
            final Set<Occurrence> seen =
                    evidence.getOccurrences() == null
                            ? new LinkedHashSet<>()
                            : new LinkedHashSet<>(evidence.getOccurrences());
            index = new OccurrenceIndex(new ArrayList<>(seen), seen);
            evidence.setOccurrences(index.list());
            occurrences.put(kept, index);
        }

        // Append each new occurrence once, in order of first appearance.
        final List<Occurrence> additions = incoming.getEvidence().getOccurrences();
        if (additions != null) {
            for (Occurrence occurrence : additions) {
                if (index.seen().add(occurrence)) {
                    index.list().add(occurrence);
                }
            }
        }

        // Keep the field absent rather than writing an empty list.
        if (index.list().isEmpty()) {
            evidence.setOccurrences(null);
            occurrences.remove(kept);
        }
    }

    private void mergeCryptoProperties(@Nonnull Component kept, @Nonnull Component incoming) {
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
            return;
        }
        if (into.getAssetType() == AssetType.PROTOCOL) {
            mergeProtocolProperties(into, from);
        } else if (into.getAssetType() == AssetType.ALGORITHM) {
            mergeAlgorithmProperties(into, from);
        } else if (into.getAssetType() == AssetType.CERTIFICATE) {
            mergeCertificateProperties(kept.getBomRef(), into, from);
        } else if (into.getAssetType() == AssetType.RELATED_CRYPTO_MATERIAL && from != null) {
            mergePublicKeyProperties(kept, incoming);
        }
    }

    private void mergePublicKeyProperties(@Nonnull Component kept, @Nonnull Component incoming) {
        // Other material types keep their own metadata.
        final RelatedCryptoMaterialProperties target =
                kept.getCryptoProperties().getRelatedCryptoMaterialProperties();
        final RelatedCryptoMaterialProperties source =
                incoming.getCryptoProperties().getRelatedCryptoMaterialProperties();
        if (target == null
                || source == null
                || target.getType() != RelatedCryptoMaterialType.PUBLIC_KEY
                || source.getType() != RelatedCryptoMaterialType.PUBLIC_KEY) {
            return;
        }

        // Partial detections can supply any of these facts independently.
        target.setFormat(
                mergeKeyFact(kept, incoming, "format", target.getFormat(), source.getFormat()));
        target.setValue(
                mergeKeyFact(kept, incoming, "value", target.getValue(), source.getValue()));
        target.setSize(mergeKeyFact(kept, incoming, "size", target.getSize(), source.getSize()));
        target.setAlgorithmRef(
                mergeKeyFact(
                        kept,
                        incoming,
                        "algorithmRef",
                        target.getAlgorithmRef(),
                        source.getAlgorithmRef()));
        if (target instanceof RelatedCryptoMaterialProperties17 into
                && source instanceof RelatedCryptoMaterialProperties17 from) {
            into.fingerprint =
                    mergeKeyFact(kept, incoming, "fingerprint", into.fingerprint, from.fingerprint);
        }
    }

    @Nullable private <T> T mergeKeyFact(
            @Nonnull Component kept,
            @Nonnull Component incoming,
            @Nonnull String field,
            @Nullable T first,
            @Nullable T second) {
        // A previously anonymous subject key can already have conflicting observations.
        if (conflicts.contains(new Conflict(incoming.getBomRef(), field))) {
            conflicts.add(new Conflict(kept.getBomRef(), field));
            return null;
        }
        return mergeFact(kept.getBomRef(), field, first, second);
    }

    /** The file encoding and suffix can vary for the same certificate. */
    private void mergeCertificateProperties(
            @Nonnull String bomRef,
            @Nonnull CryptoProperties into,
            @Nullable CryptoProperties from) {
        final CertificateProperties target = into.getCertificateProperties();
        if (target != null) {
            final CertificateProperties source =
                    from == null ? null : from.getCertificateProperties();
            target.setCertificateFormat(
                    agreed(target, source, CertificateProperties::getCertificateFormat));
            if (target instanceof CertificateProperties17 kept
                    && source instanceof CertificateProperties17 incoming) {
                kept.certificateFileExtension =
                        agreed(kept, incoming, p -> p.certificateFileExtension);
                kept.serialNumber =
                        mergeFact(bomRef, "serialNumber", kept.serialNumber, incoming.serialNumber);
                kept.fingerprint =
                        mergeFact(bomRef, "fingerprint", kept.fingerprint, incoming.fingerprint);
                kept.certificateExtensions =
                        mergeExtensions(
                                bomRef, kept.certificateExtensions, incoming.certificateExtensions);
            }
        }
    }

    /** Intrinsic facts need only agree among occurrences that actually supply them. */
    @Nullable <T> T mergeFact(
            @Nonnull String bomRef, @Nonnull String field, @Nullable T kept, @Nullable T incoming) {
        if (incoming == null || incoming.equals(kept)) {
            return kept;
        }
        final Conflict conflict = new Conflict(bomRef, field);
        if (kept != null) {
            conflicts.add(conflict);
            return null;
        }
        return conflicts.contains(conflict) ? null : incoming;
    }

    @Nullable private List<Extension> mergeExtensions(
            @Nonnull String bomRef,
            @Nullable List<Extension> first,
            @Nullable List<Extension> second) {
        final Map<String, Extension> byName = new LinkedHashMap<>();
        Stream.of(first, second)
                .filter(Objects::nonNull)
                .flatMap(List::stream)
                .forEach(extension -> {
                    final String name =
                            extension.commonExtensionName() != null
                                    ? "common:" + extension.commonExtensionName()
                                    : "custom:" + extension.customExtensionName();
                    byName.compute(
                            name, (field, kept) -> mergeExtension(bomRef, field, kept, extension));
                });
        return byName.isEmpty() ? null : new ArrayList<>(byName.values());
    }

    @Nullable private Extension mergeExtension(
            @Nonnull String bomRef,
            @Nonnull String field,
            @Nullable Extension kept,
            @Nonnull Extension incoming) {
        // A custom extension reported by name alone does not contradict a known value.
        if (kept != null && incoming.customExtensionName() != null) {
            if (kept.customExtensionValue() == null) {
                return incoming;
            }
            if (incoming.customExtensionValue() == null) {
                return kept;
            }
        }
        return mergeFact(bomRef, field, kept, incoming);
    }

    /**
     * Keep every function performed by any occurrence. A single-valued property survives only when
     * all occurrences agree on it. Once cleared, it cannot return on a later merge.
     */
    private static void mergeAlgorithmProperties(
            @Nonnull CryptoProperties into, @Nullable CryptoProperties from) {
        into.setOid(agreed(into, from, CryptoProperties::getOid));
        final AlgorithmProperties source = from == null ? null : from.getAlgorithmProperties();
        final AlgorithmProperties target = into.getAlgorithmProperties();
        final List<CryptoFunction> functions =
                union(
                        target == null ? null : target.getCryptoFunctions(),
                        source == null ? null : source.getCryptoFunctions());
        if (target == null) {
            // No single-valued property was present on the first occurrence.
            if (functions != null) {
                final AlgorithmProperties merged = new AlgorithmProperties();
                merged.setCryptoFunctions(functions);
                into.setAlgorithmProperties(merged);
            }
            return;
        }
        target.setCryptoFunctions(functions);
        target.setPrimitive(mergePrimitive(target, source));
        target.setAlgorithmFamily(agreed(target, source, AlgorithmProperties::getAlgorithmFamily));
        target.setEllipticCurve(agreed(target, source, AlgorithmProperties::getEllipticCurve));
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

    /** An unknown primitive does not contradict one that another occurrence identified. */
    @Nullable private static Primitive mergePrimitive(
            @Nonnull AlgorithmProperties target, @Nullable AlgorithmProperties source) {
        if (source != null && source.getPrimitive() != null && target.getPrimitive() != null) {
            if (target.getPrimitive() == Primitive.UNKNOWN) {
                return source.getPrimitive();
            }
            if (source.getPrimitive() == Primitive.UNKNOWN) {
                return target.getPrimitive();
            }
        }
        return agreed(target, source, AlgorithmProperties::getPrimitive);
    }

    /** The value both state, or {@code null} if either lacks it or they differ. */
    @Nullable private static <P, T> T agreed(
            @Nonnull P target, @Nullable P source, @Nonnull Function<P, T> property) {
        final T value = property.apply(target);
        return source != null && Objects.equals(value, property.apply(source)) ? value : null;
    }

    private static void mergeProtocolProperties(
            @Nonnull CryptoProperties into, @Nullable CryptoProperties from) {
        final ProtocolProperties source = from == null ? null : from.getProtocolProperties();
        ProtocolProperties target = into.getProtocolProperties();
        if (target == null) {
            target = new ProtocolProperties();
            into.setProtocolProperties(target);
        }
        target.setType(agreed(target, source, ProtocolProperties::getType));
        target.setVersion(agreed(target, source, ProtocolProperties::getVersion));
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
    @Nullable private static List<CipherSuite> unionCipherSuites(
            @Nullable List<CipherSuite> first, @Nullable List<CipherSuite> second) {
        final Map<String, CipherSuite> byName = new LinkedHashMap<>();
        Stream.concat(
                        first == null ? Stream.empty() : first.stream(),
                        second == null ? Stream.empty() : second.stream())
                .forEach(suite -> {
                    final CipherSuite merged =
                            byName.computeIfAbsent(
                                    suite.getName(),
                                    name -> {
                                        final CipherSuite copy = new CipherSuite();
                                        copy.setName(name);
                                        return copy;
                                    });
                    merged.setAlgorithms(union(merged.getAlgorithms(), suite.getAlgorithms()));
                    merged.setIdentifiers(union(merged.getIdentifiers(), suite.getIdentifiers()));
                });
        return byName.isEmpty() ? null : new ArrayList<>(byName.values());
    }

    /** Combine the settings of each configuration format reported for the same file. */
    private static void mergeData(@Nonnull Component kept, @Nonnull Component incoming) {
        if (incoming.getData() == null) {
            return;
        }
        final List<ComponentData> merged =
                kept.getData() == null ? new ArrayList<>() : new ArrayList<>(kept.getData());
        for (ComponentData data : incoming.getData()) {
            ComponentData target =
                    merged.stream()
                            .filter(d -> Objects.equals(d.getType(), data.getType()))
                            .filter(d -> Objects.equals(d.getName(), data.getName()))
                            .findFirst()
                            .orElse(null);
            if (target == null) {
                target = new ComponentData();
                target.setType(data.getType());
                target.setName(data.getName());
                merged.add(target);
            }
            final List<Property> properties = union(propertiesOf(target), propertiesOf(data));
            if (properties == null) {
                target.setContents(null);
            } else {
                final Content contents = new Content();
                contents.setProperties(properties);
                target.setContents(contents);
            }
        }
        kept.setData(merged);
    }

    @Nullable private static List<Property> propertiesOf(@Nonnull ComponentData data) {
        return data.getContents() == null ? null : data.getContents().getProperties();
    }

    /** Union in order of first appearance; {@code null} if empty, so the field stays absent. */
    @Nullable private static <T> List<T> union(@Nullable List<T> first, @Nullable List<T> second) {
        final Set<T> result = new LinkedHashSet<>();
        if (first != null) {
            result.addAll(first);
        }
        if (second != null) {
            result.addAll(second);
        }
        return result.isEmpty() ? null : new ArrayList<>(result);
    }
}
