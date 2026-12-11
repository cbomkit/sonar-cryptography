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
package com.ibm.engine.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.RETURNS_DEEP_STUBS;
import static org.mockito.Mockito.mock;

import com.ibm.engine.executive.IStatusReporting;
import com.ibm.engine.language.IScanContext;
import com.ibm.engine.model.IValue;
import com.ibm.engine.model.context.CipherContext;
import com.ibm.engine.model.factory.OperationModeFactory;
import com.ibm.engine.model.factory.ValueActionFactory;
import com.ibm.engine.rule.DetectableParameter;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.builder.DetectionRuleBuilder;
import java.util.List;
import java.util.NoSuchElementException;
import javax.annotation.Nonnull;
import org.junit.jupiter.api.Test;

/** Detected values retain their own locations and parameter-child relationships. */
class DetectionStoreTest {

    private final IDetectionRule<String> contextRule =
            new DetectionRuleBuilder<String>()
                    .createDetectionRule()
                    .forObjectTypes("*")
                    .forMethods("ctx_new")
                    .withoutParameters()
                    .buildForContext(new CipherContext())
                    .inBundle(() -> "Test")
                    .withoutDependingDetectionRules();

    private final IDetectionRule<String> initRule =
            new DetectionRuleBuilder<String>()
                    .createDetectionRule()
                    .forObjectTypes("*")
                    .forMethods("init")
                    .shouldBeDetectedAs(new ValueActionFactory<>("AES"))
                    .withoutParameters()
                    .buildForContext(new CipherContext())
                    .inBundle(() -> "Test")
                    .withoutDependingDetectionRules();

    @SuppressWarnings("unchecked")
    private final Handler<Object, String, Object, Object> handler =
            mock(Handler.class, RETURNS_DEEP_STUBS);

    @SuppressWarnings("unchecked")
    private final IScanContext<Object, String> scanContext = mock(IScanContext.class);

    @SuppressWarnings("unchecked")
    private final IStatusReporting<Object, String, Object, Object> statusReporting =
            mock(IStatusReporting.class);

    @Test
    void severalMatchesRetainTheirValuesAndLocationsInOneStore() {
        final DetectionStore<Object, String, Object, Object> store = store(contextRule);
        final DetectableParameter<String> mode =
                new DetectableParameter<>(
                        "int", 0, false, new OperationModeFactory<>(), List.of(), null);

        // Repeated matches append located values without needing a history of matched expressions.
        store.onReceivingNewDetection(
                new ValueDetection<>(
                        new ResolvedValue<>(1, "first mode"),
                        mode,
                        "init(first mode)",
                        "first mode"));
        store.onReceivingNewDetection(
                new ValueDetection<>(
                        new ResolvedValue<>(2, "second mode"),
                        mode,
                        "init(second mode)",
                        "second mode"));

        // The first local value anchors the finding; later values keep their distinct locations.
        assertThat(store.getDetectionValues())
                .extracting(IValue::asString)
                .containsExactly("1", "2");
        assertThat(store.getDetectionValues())
                .extracting(IValue::getLocation)
                .containsExactly("first mode", "second mode");
        assertThat(new Finding<>(store).getMarkerTree()).isEqualTo("first mode");
    }

    @Test
    void parameterNestingPreservesTheValueAndItsLocation() {
        final DetectionStore<Object, String, Object, Object> parent = store(initRule);
        parent.onReceivingNewDetection(new MethodDetection<>("cipher()", "cipher"));
        final DetectableParameter<String> mode =
                new DetectableParameter<>(
                        "int", 0, false, new OperationModeFactory<>(), List.of(), -1);

        // The rule's declared nesting attaches the value below its action.
        parent.onReceivingNewDetection(
                new ValueDetection<>(new ResolvedValue<>(1, "mode"), mode, "init(mode)", "mode"));
        assertThat(parent.getChildrenForMethod())
                .singleElement()
                .satisfies(child -> {
                    assertThat(child.getDetectionValues())
                            .extracting(IValue::asString)
                            .containsExactly("1");
                    assertThat(child.getDetectionValues())
                            .extracting(IValue::getLocation)
                            .containsExactly("mode");
                });
        assertThat(new Finding<>(parent).getMarkerTree()).isEqualTo("cipher");
    }

    @Test
    void findingIsReportedOnItsFirstValue() {
        final DetectionStore<Object, String, Object, Object> store = store(initRule);
        store.onReceivingNewDetection(new MethodDetection<>("init()", "init"));

        assertThat(new Finding<>(store).getMarkerTree()).isEqualTo("init");
    }

    @Test
    void matchedCallWithoutLocalValuesCannotProvideAFindingMarker() {
        final DetectionStore<Object, String, Object, Object> context = store(contextRule);
        context.onReceivingNewDetection(new MethodDetection<>("ctx_new()", null));
        final DetectionStore<Object, String, Object, Object> init = store(initRule);
        init.onReceivingNewDetection(new MethodDetection<>("init()", null));
        context.attach(init);

        assertThatThrownBy(() -> new Finding<>(context).getMarkerTree())
                .isInstanceOf(NoSuchElementException.class);
    }

    @Test
    void descendantValuesCannotProvideAFindingMarkerForAnEmptyRoot() {
        final DetectionStore<Object, String, Object, Object> root = store(contextRule);
        final DetectionStore<Object, String, Object, Object> empty = store(contextRule);
        final DetectionStore<Object, String, Object, Object> init = store(initRule);
        init.onReceivingNewDetection(new MethodDetection<>("init()", null));
        empty.attach(init);
        root.attach(empty);

        assertThatThrownBy(() -> new Finding<>(root).getMarkerTree())
                .isInstanceOf(NoSuchElementException.class);
    }

    @Nonnull
    private DetectionStore<Object, String, Object, Object> store(
            @Nonnull IDetectionRule<String> rule) {
        return new DetectionStore<>(0, rule, scanContext, handler, statusReporting);
    }
}
