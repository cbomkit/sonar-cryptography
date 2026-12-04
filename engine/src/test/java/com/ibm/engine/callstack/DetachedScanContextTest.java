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
package com.ibm.engine.callstack;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;
import static org.mockito.Mockito.mock;

import com.ibm.engine.detection.IType;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.sonar.api.batch.fs.InputFile;

class DetachedScanContextTest {

    private interface TestTree {}

    private record SavedPosition(int line) implements TestTree, DetachedLocation {}

    @Test
    void exposesFilePathAndInputFileWithoutPinningAst() {
        InputFile inputFile = mock(InputFile.class);
        DetachedScanContext<Object, Object> ctx =
                new DetachedScanContext<>(inputFile, "/abs/path/CrossFileUsage.java", null);

        assertThat(ctx.getFilePath()).isEqualTo("/abs/path/CrossFileUsage.java");
        assertThat(ctx.getInputFile()).isSameAs(inputFile);
    }

    @Test
    void skipsReportingWhenTheReporterIsUnavailable() {
        // A detached context has no live scanner context, so it cannot raise a tree-based issue; it
        // silently skips rather than failing the analysis. The CBOM node is still produced.
        DetachedScanContext<Object, Object> ctx =
                new DetachedScanContext<>(mock(InputFile.class), "/p/F.java", null);
        assertThatCode(() -> ctx.reportIssue(new Object(), new SavedPosition(7), "msg"))
                .doesNotThrowAnyException();
    }

    @Test
    void reportsTheSavedLocationFromADetachedCall() {
        // Capture a location using a tree type owned by this test language.
        SavedPosition location = new SavedPosition(7);
        ArgSnapshot<TestTree> argument =
                new ArgSnapshot<>(
                        0, List.of(new ArgSnapshot.ResolvedSnapshotValue<>("AES", location)));

        // Record a detached call with a reporter that accepts the same tree type.
        List<TestTree> reported = new ArrayList<>();
        DetachedScanContext<String, TestTree> context =
                new DetachedScanContext<>(
                        mock(InputFile.class),
                        "/example",
                        (rule, tree, message) -> reported.add(tree));
        DetachedCall<String, TestTree> call =
                new DetachedCall<>(
                        mock(IType.class), "make", List.of(), List.of(argument), context);

        // Replay the saved argument and confirm that a live tree cannot reach the reporter.
        TestTree saved = call.arguments().get(0).values().get(0).location();
        call.publisher().reportIssue("rule", saved, "finding");
        call.publisher().reportIssue("rule", mock(TestTree.class), "live node");
        assertThat(reported).containsExactly(location);
    }

    @Test
    void rejectsALiveTreeAtSnapshotCreation() {
        TestTree liveTree = mock(TestTree.class);
        assertThatIllegalArgumentException()
                .isThrownBy(() -> new ArgSnapshot.ResolvedSnapshotValue<>("AES", liveTree))
                .withMessageContaining("DetachedLocation");
    }
}
