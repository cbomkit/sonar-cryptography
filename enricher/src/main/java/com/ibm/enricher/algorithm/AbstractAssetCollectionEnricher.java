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
package com.ibm.enricher.algorithm;

import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.collections.AbstractAssetCollection;
import java.util.function.UnaryOperator;
import javax.annotation.Nonnull;

public final class AbstractAssetCollectionEnricher {

    private AbstractAssetCollectionEnricher() {}

    /** Applies in-place enrichment to the existing collection members. */
    public static void enrichMembers(
            @Nonnull INode node, @Nonnull UnaryOperator<INode> enrichMember) {
        if (node instanceof AbstractAssetCollection<?> collection) {
            collection.getCollection().forEach(enrichMember::apply);
        }
    }
}
