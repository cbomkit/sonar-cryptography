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
package com.ibm.plugin.translation.reorganizer;

import com.ibm.mapper.model.BlockCipher;
import com.ibm.mapper.model.BlockSize;
import com.ibm.mapper.model.ILocatedNode;
import com.ibm.mapper.model.INode;
import com.ibm.mapper.model.Mode;
import com.ibm.mapper.model.NodeOrigin;
import com.ibm.mapper.model.algorithms.AES;
import com.ibm.mapper.model.algorithms.DES;
import com.ibm.mapper.model.algorithms.DESede;
import com.ibm.mapper.model.algorithms.RC2;
import com.ibm.mapper.model.algorithms.TripleDES;
import com.ibm.mapper.model.mode.CFB;
import com.ibm.mapper.model.mode.OFB;
import com.ibm.mapper.reorganizer.IReorganizerRule;
import com.ibm.mapper.reorganizer.builder.ReorganizerRuleBuilder;
import java.util.Optional;
import javax.annotation.Nonnull;

/**
 * Moves the size that {@code SymmetricAlgorithm.FeedbackSize} sets onto the CFB or OFB mode it is
 * the feedback width of.
 *
 * <p>{@code aes.Mode = CipherMode.CFB} and {@code aes.FeedbackSize = 8} are separate statements on
 * the algorithm object, and no call links one to the other, so a depending rule cannot place the
 * size under the mode: translation puts both under the cipher, where the size replaces the cipher's
 * block size. The model records a feedback width as the block size of the mode, as {@code CFB(8,
 * ...)} does for a name such as {@code CFB8}, so the size is moved onto the mode and the cipher
 * gets its block size back. .NET ignores the feedback size of the other modes, so without a CFB or
 * OFB mode the size is only removed from the cipher.
 */
public final class DotNetFeedbackSizeReorganizer {

    /** The synthetic setter the C# tree gives a {@code FeedbackSize} assignment. */
    private static final String SET_FEEDBACK_SIZE = "set_FeedbackSize";

    private DotNetFeedbackSizeReorganizer() {
        // nothing
    }

    @Nonnull
    public static final IReorganizerRule MOVE_FEEDBACK_SIZE_ONTO_MODE =
            new ReorganizerRuleBuilder()
                    .createReorganizerRule()
                    .forNodeKind(BlockCipher.class)
                    .withDetectionCondition((node, parent, roots) -> feedbackSize(node).isPresent())
                    .perform((node, parent, roots) -> {
                        final Optional<BlockSize> feedback = feedbackSize(node);
                        if (feedback.isEmpty()) {
                            return roots;
                        }
                        node.removeChildOfType(BlockSize.class);
                        node.hasChildOfType(Mode.class)
                                .filter(mode -> mode instanceof CFB || mode instanceof OFB)
                                .ifPresent(mode -> mode.put(feedback.get()));
                        blockSizeOf(node).ifPresent(node::put);
                        return roots;
                    });

    /** The size the {@code FeedbackSize} setter detected for a cipher, if any. */
    @Nonnull
    private static Optional<BlockSize> feedbackSize(@Nonnull INode cipher) {
        return cipher.hasChildOfType(BlockSize.class)
                .filter(BlockSize.class::isInstance)
                .map(BlockSize.class::cast)
                .filter(size -> size.getOrigin() == NodeOrigin.DETECTED)
                .filter(size -> size.getDetectionContext().keywords().contains(SET_FEEDBACK_SIZE));
    }

    /** The block size of the .NET ciphers that have a feedback size, as their model gives it. */
    @Nonnull
    private static Optional<BlockSize> blockSizeOf(@Nonnull INode cipher) {
        if (!(cipher instanceof ILocatedNode located)) {
            return Optional.empty();
        }
        final Integer bits;
        if (cipher instanceof AES) {
            bits = 128;
        } else if (cipher instanceof DES
                || cipher instanceof DESede
                || cipher instanceof TripleDES
                || cipher instanceof RC2) {
            bits = 64;
        } else {
            return Optional.empty();
        }
        return Optional.of(BlockSize.ofDefault(bits, located.getDetectionContext()));
    }
}
