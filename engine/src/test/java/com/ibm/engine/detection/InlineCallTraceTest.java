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
package com.ibm.engine.detection;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.ibm.engine.language.ILanguageSupport;
import com.ibm.engine.rule.DetectionRule;
import com.ibm.engine.rule.IDetectionRule;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class InlineCallTraceTest {
    private record CallSite(int line, int column) {}

    @Test
    void dependentRuleReceivesTheProducingCallOrNoSymbol() {
        // Each detection starts a dependent rule in the same enclosing method.
        ILanguageSupport<Object, String, CallSite, Object> support = mock();
        IDetectionEngine<String, CallSite> adapter = mock();
        when(support.createDetectionEngineInstance(any())).thenReturn(adapter);
        when(support.getEnclosingMethod(any())).thenReturn(Optional.of("configure"));
        IDetectionRule<String> dependentRule = mock();
        var rule =
                new DetectionRule<String>(
                        mock(), false, List.of(), null, mock(), mock(), List.of(dependentRule));
        var store = new DetectionStore<>(0, rule, mock(), new Handler<>(support), mock());

        // Two inline calls share a source line. The third call has no identity from the adapter.
        var first = new CallSite(1, 5);
        var second = new CallSite(1, 20);
        when(adapter.getAssignedSymbol("first"))
                .thenReturn(Optional.of(TraceSymbol.createFrom(first)));
        when(adapter.getAssignedSymbol("second"))
                .thenReturn(Optional.of(TraceSymbol.createFrom(second)));
        when(adapter.getAssignedSymbol("unknown")).thenReturn(Optional.empty());

        // Capture the trace when the dependent visitor actually visits the method.
        List<TraceSymbol<CallSite>> visited = new ArrayList<>();
        when(support.getBaseMethodVisitorFactory())
                .thenReturn((trace, engine) -> method -> visited.add(trace));
        for (String expression : List.of("first", "second", "unknown")) {
            store.onReceivingNewDetection(new MethodDetection<>(expression, null));
        }

        // The visitor can distinguish the two producers and still handle an unknown target.
        assertThat(visited).extracting(TraceSymbol::getSymbol).containsExactly(first, second, null);
        assertThat(visited.get(0).is(TraceSymbol.State.SYMBOL)).isTrue();
        assertThat(visited.get(1).is(TraceSymbol.State.SYMBOL)).isTrue();
        assertThat(visited.get(2).is(TraceSymbol.State.NO_SYMBOL)).isTrue();
    }
}
