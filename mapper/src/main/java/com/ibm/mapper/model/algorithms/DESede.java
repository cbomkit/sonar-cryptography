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
package com.ibm.mapper.model.algorithms;

import com.ibm.mapper.model.IPrimitive;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Padding;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

/**
 * @deprecated Use {@link TripleDES} for all Triple DES primitives.
 */
@Deprecated
public final class DESede extends TripleDES {

    public DESede(@Nonnull DetectionLocation detectionLocation) {
        super(detectionLocation);
    }

    public DESede(int keyLength, @Nonnull DetectionLocation detectionLocation) {
        super(keyLength, detectionLocation);
    }

    public DESede(int keyLength, @Nonnull Mode mode, @Nonnull DetectionLocation detectionLocation) {
        super(keyLength, mode, detectionLocation);
    }

    public DESede(
            int keyLength,
            @Nonnull Mode mode,
            @Nonnull Padding padding,
            @Nonnull DetectionLocation detectionLocation) {
        super(keyLength, mode, padding, detectionLocation);
    }

    public DESede(@Nonnull final Class<? extends IPrimitive> asKind, @Nonnull DESede desEde) {
        super(asKind, desEde);
    }
}
