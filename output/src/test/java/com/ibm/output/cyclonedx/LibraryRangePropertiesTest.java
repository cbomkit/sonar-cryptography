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
package com.ibm.output.cyclonedx;

import static org.assertj.core.api.Assertions.assertThat;

import com.ibm.engine.rule.version.LibraryRange;
import com.ibm.engine.rule.version.VersionRange;
import com.ibm.mapper.model.AssetProperty;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.algorithms.RSA;
import com.ibm.mapper.utils.DetectionLocation;
import com.ibm.output.cyclondx.CBOMOutputFile;
import com.ibm.output.cyclondx.LibraryRangeProperties;
import java.util.List;
import javax.annotation.Nonnull;
import org.cyclonedx.model.Bom;
import org.cyclonedx.model.Property;
import org.junit.jupiter.api.Test;

class LibraryRangePropertiesTest extends TestBase {

    private final DetectionLocation since184 =
            new DetectionLocation("b.java", 2, 1, List.of(), bundle)
                    .withLibraryRange(new LibraryRange("bcprov", VersionRange.of("1.84", "")));

    private final DetectionLocation until187 =
            new DetectionLocation("c.java", 3, 1, List.of(), bundle)
                    .withLibraryRange(new LibraryRange("bcprov", VersionRange.of("", "1.87")));

    @Test
    void listsTheRangeOfEachFinding() {
        this.assertsNodes(
                () -> List.<INode>of(new RSA(since184), new RSA(until187)),
                bom ->
                        assertThat(libraries(bom))
                                .containsExactly("bcprov@[1.84,)", "bcprov@(,1.87)"));
    }

    @Test
    void marksAComponentAlsoFoundByARuleForEveryRelease() {
        // in either order: the first finding must not decide what the merged component shows
        this.assertsNodes(
                () -> List.<INode>of(new RSA(detectionLocation), new RSA(since184)),
                bom ->
                        assertThat(libraries(bom))
                                .containsExactly(
                                        LibraryRangeProperties.ANY_RELEASE, "bcprov@[1.84,)"));
        this.assertsNodes(
                () -> List.<INode>of(new RSA(since184), new RSA(detectionLocation)),
                bom ->
                        assertThat(libraries(bom))
                                .containsExactly(
                                        "bcprov@[1.84,)", LibraryRangeProperties.ANY_RELEASE));
    }

    @Test
    void addsNothingForAComponentFoundOnlyByRulesForEveryRelease() {
        this.assertsNodes(
                () -> List.<INode>of(new RSA(detectionLocation), new RSA(detectionLocation)),
                bom -> assertThat(bom.getComponents().get(0).getProperties()).isNullOrEmpty());
    }

    @Test
    void derivesLibraryPropertiesOnlyFromDetectionLocations() {
        RSA platform = new RSA(detectionLocation);
        platform.addProperty("cbomkit:library", "caller@*");
        RSA library = new RSA(since184);
        library.addProperty("cbomkit:library", "other@*");
        library.addProperty("example:owner", "team");

        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(platform));
        assertThat(output.getBom().getComponents().getFirst().getProperties()).isNull();
        assertThat(platform.getProperties())
                .containsExactly(new AssetProperty("cbomkit:library", "caller@*"));

        output.add(List.of(library));
        assertThat(output.getBom().getComponents().getFirst().getProperties())
                .containsExactly(
                        new Property("example:owner", "team"),
                        new Property("cbomkit:library", "*"),
                        new Property("cbomkit:library", "bcprov@[1.84,)"));
    }

    @Test
    void preservesCallerPropertiesWhenUpdatingLibraryRangesAcrossReads() {
        RSA first = new RSA(since184);
        first.addProperty("example:owner", "team");
        RSA second = new RSA(detectionLocation);
        second.addProperty("example:reviewer", "team");

        CBOMOutputFile output = new CBOMOutputFile();
        output.add(List.of(first));
        assertThat(libraries(output.getBom())).containsExactly("bcprov@[1.84,)");
        output.add(List.of(second));
        assertThat(output.getBom().getComponents().getFirst().getProperties())
                .containsExactly(
                        new Property("example:owner", "team"),
                        new Property("example:reviewer", "team"),
                        new Property("cbomkit:library", "bcprov@[1.84,)"),
                        new Property("cbomkit:library", "*"));
    }

    @Test
    void writesTheSameValuesEveryTimeTheBomIsBuilt() {
        final CBOMOutputFile outputFile = new CBOMOutputFile();
        outputFile.add(List.of(new RSA(since184)));
        outputFile.add(List.of(new RSA(detectionLocation)));
        assertThat(libraries(outputFile.getBom())).hasSize(2);
        assertThat(libraries(outputFile.getBom()))
                .containsExactly("bcprov@[1.84,)", LibraryRangeProperties.ANY_RELEASE);
    }

    @Nonnull
    private static List<String> libraries(@Nonnull Bom bom) {
        assertThat(bom.getComponents()).hasSize(1);
        final List<Property> properties = bom.getComponents().get(0).getProperties();
        return properties == null
                ? List.of()
                : properties.stream()
                        .filter(p -> LibraryRangeProperties.PROPERTY_NAME.equals(p.getName()))
                        .map(Property::getValue)
                        .toList();
    }
}
