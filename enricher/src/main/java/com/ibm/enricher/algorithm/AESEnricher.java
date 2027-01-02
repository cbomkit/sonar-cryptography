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
import com.ibm.mapper.model.KeyWrap;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.Oid;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.mode.CBC;
import com.ibm.mapper.model.mode.CCM;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.EAX;
import com.ibm.mapper.model.mode.ECB;
import com.ibm.mapper.model.mode.GCM;
import com.ibm.mapper.model.mode.GCMSIV;
import com.ibm.mapper.model.mode.KW;
import com.ibm.mapper.model.mode.KWP;
import com.ibm.mapper.model.mode.OCB;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.model.mode.SIV;
import com.ibm.mapper.model.mode.XTS;
import java.util.Map;
import java.util.Optional;
import javax.annotation.Nonnull;
import javax.annotation.Nullable;

/**
 * Adds the OID of an AES cipher and marks its AEAD modes (GCM, CCM, GCM-SIV, OCB, SIV and EAX) as
 * authenticated encryption unless the scanner identified key wrapping.
 *
 * <p>Only a key length and a mode that are registered together have an OID of their own: those of
 * the NIST arc {@code 2.16.840.1.101.3.4.1} (ECB, CBC, OFB, CFB, key wrap with and without padding,
 * GCM and CCM) and the IEEE 1619 OIDs of XTS. The registered OFB and CFB use a 128-bit feedback, so
 * CFB1 and CFB8 have none, and neither have CTR, OCB, SIV and the others. Any other AES gets the
 * OID of AES itself, which names the algorithm without a key length or mode.
 */
public class AESEnricher implements IEnricher {
    private static final String BASE_OID = "2.16.840.1.101.3.4.1";

    private static final int REGISTERED_FEEDBACK = 128;

    private static final Map<Class<? extends Mode>, Integer> MODE_OID_MAP =
            Map.of(
                    ECB.class, 1, CBC.class, 2, OFB.class, 3, CFB.class, 4, KW.class, 5, GCM.class,
                    6, CCM.class, 7, KWP.class, 8);

    private static final Map<Integer, Integer> KEYSIZE_OID_MAP = Map.of(128, 0, 192, 20, 256, 40);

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
        // add oid
        final Oid oid = new Oid(buildOid(keyLength, mode), aes.getDetectionContext());
        aes.put(oid);

        // An explicit key-wrapping use takes precedence over the mode's default primitive.
        if (!aes.is(KeyWrap.class) && isAuthenticated(mode)) {
            return new AES(AuthenticatedEncryption.class, aes);
        }
        return aes;
    }

    private static boolean isAuthenticated(@Nullable Mode mode) {
        return mode instanceof GCM
                || mode instanceof CCM
                || mode instanceof GCMSIV
                || mode instanceof OCB
                || mode instanceof SIV
                || mode instanceof EAX;
    }

    @Nonnull
    private String buildOid(@Nullable KeyLength keyLength, @Nullable Mode mode) {
        if (keyLength == null || mode == null) {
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

        final Integer keySizeOffset = KEYSIZE_OID_MAP.get(keyLength.getValue());
        final Integer modeNumber = MODE_OID_MAP.get(mode.getClass());
        if (keySizeOffset == null || modeNumber == null || !hasRegisteredFeedback(mode)) {
            return BASE_OID;
        }
        return BASE_OID + "." + (keySizeOffset + modeNumber);
    }

    /**
     * Whether a mode is registered with its feedback, if it has one. OFB and CFB carry their
     * feedback as their block size, e.g. 8 for {@code CFB8}; without one they use the block size of
     * AES.
     */
    private static boolean hasRegisteredFeedback(@Nonnull Mode mode) {
        if (!(mode instanceof CFB || mode instanceof OFB)) {
            return true;
        }
        final Optional<BlockSize> feedback = mode.getBlockSize();
        return feedback.isEmpty() || feedback.get().getValue() == REGISTERED_FEEDBACK;
    }
}
