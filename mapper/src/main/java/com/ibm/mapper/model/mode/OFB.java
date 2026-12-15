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
package com.ibm.mapper.model.mode;

import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.utils.DetectionLocation;
import javax.annotation.Nonnull;

public final class OFB extends Mode {

    /*
     * NOTE:
     * CFB/OFB with no specified value defaults to the block size of the algorithm.
     * (i.e. AES is 128; Blowfish, DES, DESede, and RC2 are 64.)
     */
    public OFB(@Nonnull DetectionLocation detectionLocation) {
        super("OFB", detectionLocation);
    }

    /** The feedback width {@code s} is recorded as the block size of the mode. */
    public OFB(int s, @Nonnull DetectionLocation detectionLocation) {
        super("OFB", new BlockSize(s, detectionLocation), detectionLocation);
    }

    /** Returns a name of the form "OFBs" where s is the feedback width, if one is given. */
    @Nonnull
    @Override
    public String asString() {
        return getName() + getBlockSize().map(BlockSize::asString).orElse("");
    }
}
