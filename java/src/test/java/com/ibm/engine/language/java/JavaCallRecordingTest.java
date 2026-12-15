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
package com.ibm.engine.language.java;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.ibm.engine.callstack.CallContextStats;
import com.ibm.engine.detection.DetectionStore;
import com.ibm.engine.detection.Handler;
import com.ibm.engine.detection.IType;
import com.ibm.engine.detection.MatchContext;
import com.ibm.engine.detection.MethodDetection;
import com.ibm.engine.detection.MethodMatcher;
import com.ibm.engine.hooks.MethodInvocationHookWithReturnResolvement;
import com.ibm.engine.language.IScanContext;
import com.ibm.engine.rule.IDetectionRule;
import com.ibm.engine.rule.MethodDetectionRule;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.sonar.api.batch.fs.InputFile;
import org.sonar.plugins.java.api.JavaCheck;
import org.sonar.plugins.java.api.JavaFileScannerContext;
import org.sonar.plugins.java.api.semantic.Symbol;
import org.sonar.plugins.java.api.tree.Arguments;
import org.sonar.plugins.java.api.tree.MethodInvocationTree;
import org.sonar.plugins.java.api.tree.Tree;

class JavaCallRecordingTest {
    @Test
    void threeRulesAnalyzeBothCallSitesButPrepareEachSnapshotOnce(@TempDir Path checkout) {
        // The two sites invoke the same method in one file and share a scan-wide call stack.
        JavaLanguageTranslation translation = mock();
        JavaLanguageSupport support = mock();
        when(support.translation()).thenReturn(translation);
        when(support.isDetachableCall(any())).thenReturn(true);
        var handler = new Handler<>(support);
        IScanContext<JavaCheck, Tree> caller = mock();
        InputFile file = mock();
        var source = checkout.resolve("module/Caller.java").toUri();
        when(file.uri()).thenReturn(source);
        when(caller.getInputFile()).thenReturn(file);
        when(caller.getFilePath()).thenReturn(source.getPath());
        when(caller.projectDirectory()).thenReturn(checkout);
        var sites = List.of(mock(MethodInvocationTree.class), mock(MethodInvocationTree.class));
        var context = MatchContext.createForHookContext();
        IType owner = "Factory"::equals;
        for (var site : sites) {
            when(site.is(Tree.Kind.METHOD_INVOCATION)).thenReturn(true);
            when(site.arguments()).thenReturn(mock(Arguments.class));
            when(translation.getMethodNames(context, site)).thenReturn(List.of("create"));
            when(translation.getInvokedObjectTypeString(context, site))
                    .thenReturn(Optional.of(owner));
        }

        // Visit both sites with three distinct rules and check that each store receives both
        // detections.
        for (int i = 0; i < 3; i++) {
            DetectionStore<JavaCheck, Tree, Symbol, JavaFileScannerContext> store = mock();
            IDetectionRule<Tree> rule = mock();
            when(store.getDetectionRule()).thenReturn(rule);
            when(store.getScanContext()).thenReturn(caller);
            when(rule.match(any(), eq(translation))).thenReturn(true);
            when(rule.is(MethodDetectionRule.class)).thenReturn(true);
            var engine = new JavaDetectionEngine(store, handler);
            for (var site : sites) {
                engine.run(site);
                verify(store).onReceivingNewDetection(new MethodDetection<>(site, null));
            }
        }

        // Each snapshot reads its call signature once and both records survive file detachment.
        verify(caller, times(sites.size())).getFilePath();
        handler.detachCallsForFile(file);
        assertThat(handler.callContextStats()).isEqualTo(new CallContextStats(0, 2, 2, 1));
        for (var site : sites) {
            verify(translation).getMethodParameterTypes(context, site);
        }

        // A hook in another file replays both sites with the original scan root.
        List<String> replayed = new ArrayList<>();
        handler.subscribeToCallStackAgent(call -> replayed.add(call.publisher().getRelativePath()));
        Tree definition = mock();
        when(support.createMethodMatcherBasedOn(definition))
                .thenReturn(new MethodMatcher<>("Factory", "create", List.of()));
        handler.onNewHookSubscription(
                new MethodInvocationHookWithReturnResolvement<>(definition, mock(), context),
                mock());
        assertThat(replayed).containsExactly("module/Caller.java", "module/Caller.java");
    }
}
