/*
 * Sonar Cryptography Plugin
 * Copyright (C) 2025 PQCA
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
package org.pqca.indexing;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.File;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.pqca.errors.ClientDisconnected;
import org.pqca.indexing.csharp.CSharpIndexService;
import org.sonar.api.batch.fs.InputFile;

class CSharpIndexServiceTest {
    @Test
    void indexesBothFilesByDefault() throws ClientDisconnected {
        final CSharpIndexService csharpIndexService =
                new CSharpIndexService(new File("src/test/files/csharp/dotnet"));
        final List<ProjectModule> projectModules = csharpIndexService.index(null);

        assertThat(projectModules).hasSize(1);
        assertThat(projectModules.getFirst().identifier()).isEqualTo("");
        assertThat(projectModules.getFirst().inputFileList())
                .extracting(InputFile::filename)
                .containsExactlyInAnyOrder("DotNetAESTestFile.cs", "DotNetSHATestFile.cs");
    }

    @Test
    void excludesOnlyTheMatchingFile() throws ClientDisconnected {
        // Exclude the AES fixture by filename before indexing.
        final CSharpIndexService csharpIndexService =
                new CSharpIndexService(new File("src/test/files/csharp/dotnet"));
        csharpIndexService.setExcludePatterns(List.of("AES"));
        final List<ProjectModule> projectModules = csharpIndexService.index(null);

        // The SHA fixture belongs to the same module and should still be indexed.
        assertThat(projectModules).hasSize(1);
        assertThat(projectModules.getFirst().identifier()).isEqualTo("");
        assertThat(projectModules.getFirst().inputFileList())
                .extracting(InputFile::filename)
                .containsExactly("DotNetSHATestFile.cs");
    }
}
