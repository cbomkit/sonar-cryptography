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
package com.ibm.engine.rule.version;

import java.util.Arrays;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.annotation.Nonnull;

/**
 * A library or platform release number such as {@code 1.78.1}, {@code 21} or {@code 3.12}, compared
 * numerically component by component. Missing trailing components count as zero, so {@code 1.81}
 * equals {@code 1.81.0}.
 *
 * <p>Only dot-separated non-negative integers are accepted, optionally after a {@code v} as Go
 * writes them ({@code v0.31.0} is {@code 0.31.0}). Qualifiers such as {@code -rc1} are rejected
 * rather than guessed at, because a version range is only as good as its bounds.
 */
public final class Version implements Comparable<Version> {

    private static final Pattern FORMAT = Pattern.compile("v?(\\d+(\\.\\d+)*)");

    @Nonnull private final int[] components;
    @Nonnull private final String text;

    private Version(@Nonnull int[] components, @Nonnull String text) {
        this.components = components;
        this.text = text;
    }

    @Nonnull
    public static Version of(@Nonnull String text) {
        final Matcher matcher = FORMAT.matcher(text);
        if (!matcher.matches()) {
            throw new IllegalArgumentException(
                    "Not a version: '" + text + "' (expected dot-separated numbers, e.g. 1.81)");
        }
        final String number = matcher.group(1);
        final int[] components =
                Arrays.stream(number.split("\\.")).mapToInt(Integer::parseInt).toArray();
        return new Version(components, number);
    }

    @Override
    public int compareTo(@Nonnull Version other) {
        final int length = Math.max(components.length, other.components.length);
        for (int i = 0; i < length; i++) {
            final int mine = i < components.length ? components[i] : 0;
            final int theirs = i < other.components.length ? other.components[i] : 0;
            if (mine != theirs) {
                return Integer.compare(mine, theirs);
            }
        }
        return 0;
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof Version version && compareTo(version) == 0;
    }

    @Override
    public int hashCode() {
        int end = components.length;
        while (end > 0 && components[end - 1] == 0) {
            end--;
        }
        return Arrays.hashCode(Arrays.copyOf(components, end));
    }

    @Nonnull
    @Override
    public String toString() {
        return text;
    }
}
