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
package com.ibm.mapper.model;

/**
 * Marks an occurrence of cryptographic material, including keys, credentials, signatures, digests
 * and tokens. Use {@code node instanceof ICryptographyMaterial} to find these nodes as a group.
 * {@link INode#is(Class)} still checks the exact kind, such as {@link PublicKey}.
 *
 * <p>Algorithm parameters such as {@link SaltLength} describe a size without identifying an
 * occurrence of the material itself.
 */
public interface ICryptographyMaterial extends ILocatedNode {}
