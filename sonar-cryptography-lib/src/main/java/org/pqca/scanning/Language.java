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
package org.pqca.scanning;

import java.util.Set;
import javax.annotation.Nonnull;

public enum Language {
  JAVA("java"),
  PYTHON("python", "py"),
  GO("go"),
  CSHARP("cs"),
  CPP("cxx", "c", "cc", "cpp", "cxx", "c++", "h", "hh", "hpp", "hxx", "h++", "ipp", "inl", "tpp",
      "cppm", "ixx");

  @Nonnull private final String sonarKey;
  @Nonnull private final Set<String> fileExtensions;

  Language(@Nonnull String sonarKey, @Nonnull String... fileExtensions) {
    this.sonarKey = sonarKey;
    this.fileExtensions = Set.of(fileExtensions);
  }

  Language(@Nonnull String sonarKey) {
    this.sonarKey = sonarKey;
    this.fileExtensions = Set.of(sonarKey);
  }

  @Nonnull
  public Set<String> fileExtensions() {
    return fileExtensions;
  }

  @Nonnull
  public String sonarKey() {
    return sonarKey;
  }
}
