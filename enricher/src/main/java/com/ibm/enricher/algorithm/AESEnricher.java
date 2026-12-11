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

import com.ibm.enricher.IEnricher;
import com.ibm.mapper.model.AuthenticatedEncryption;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.KeyLength;
import com.ibm.mapper.model.Mac;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.ECB;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.GMAC;
import com.ibm.mapper.model.mode.KW;
import com.ibm.mapper.model.mode.KWP;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.model.mode.XTS;
import com.ibm.mapper.utils.Utils;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

public class AESEnricher implements IEnricher {
    private static final String BASE_OID = "2.16.840.1.101.3.4.1";

    private static final Map<Class<? extends Mode>, Integer> MODE_OID_MAP =
            Map.of(
                    ECB.class, 1,
                    CBC.class, 2,
                    OFB.class, 3,
                    CFB.class, 4,
                    KW.class, 5,
                    GCM.class, 6,
                    CCM.class, 7,
                    KWP.class, 8,
                    // RFC 9044
                    GMAC.class, 9);

    private static final Map<Integer, Integer> KEYSIZE_OID_MAP =
            Map.of(
                    192, 2,
                    256, 4);

    @Nonnull
    @Override
    public INode enrich(@Nonnull INode node) {
        if (node instanceof AES aes) {
            return enrich(aes);
        }
        return node;
    }

    @Nonnull
    private INode enrich(@Nonnull AES aes) {
        @Nullable KeyLength keyLength = aes.getKeyLength().orElse(null);
        @Nullable final Mode mode = aes.getMode().orElse(null);
        if (aes.is(Mac.class)) {
            aes.put(new Oid(buildMacOid(keyLength, mode), aes.getDetectionContext()));
            return aes;
        }
        // add oid
        final Oid oid = new Oid(buildOid(keyLength, mode), aes.getDetectionContext());
        aes.put(oid);

        // authenticated encryption
        if (mode instanceof GCM || mode instanceof CCM) {
            return new AES(AuthenticatedEncryption.class, aes);
        }
        return aes;
    }

    /**
     * The OID of AES as a MAC: of the GMAC with its key length (RFC 9044), otherwise of AES. The
     * OIDs of the other modes are those of AES encryption in that mode.
     */
    @Nonnull
    private String buildMacOid(@Nullable KeyLength keyLength, @Nullable Mode mode) {
        if (mode instanceof GMAC && keyLength != null) {
            return buildOid(keyLength, mode);
        }
        return BASE_OID;
    }

    @Nonnull
    private String buildOid(@Nullable KeyLength keyLength, @Nullable Mode mode) {
        if (keyLength == null) {
            return BASE_OID;
        }

        // IEEE 1619 assigns XTS variant OIDs in a separate arc.
        if (mode instanceof XTS) {
            return switch (keyLength.getValue()) {
                case 128 -> "1.3.111.2.1619.0.1.1";
                case 256 -> "1.3.111.2.1619.0.1.2";
                default -> BASE_OID;
            };
        }

        // Derive the OID for other modes from the NIST AES arc.
        StringBuilder builder = new StringBuilder(BASE_OID);
        Integer keySizeOidNumber = KEYSIZE_OID_MAP.get(keyLength.getValue());
        if (keySizeOidNumber != null) {
            builder.append(".").append(keySizeOidNumber);
        }

        if (mode == null) {
            return builder.toString();
        }
        Integer modeOidNumber = MODE_OID_MAP.get(mode.getClass());
        if (modeOidNumber != null && hasFullBlockFeedback(mode)) {
            if (keySizeOidNumber == null) {
                builder.append(".");
            }
            builder.append(modeOidNumber);
        }
        return builder.toString();
    }

    /**
     * The OIDs of AES in CFB and OFB mode are for a feedback of one block (128 bits). The feedback
     * size is given in the name of the mode (e.g. {@code CFB8}) or as its block size.
     */
    private static boolean hasFullBlockFeedback(@Nonnull Mode mode) {
        if (!(mode instanceof CFB) && !(mode instanceof OFB)) {
            return true;
        }
        final Optional<Integer> feedbackSize =
                mode.getBlockSize()
                        .map(BlockSize::getValue)
                        .or(() ->
                                Utils.extractNumberFormString(mode.getName())
                                        .map(Integer::valueOf));
        return feedbackSize.map(size -> size == 128).orElse(true);
    }
}
