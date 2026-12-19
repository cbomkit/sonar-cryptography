package org.pqca.errors;

public enum Severity {
  INFO,
  WARNING,
  ERROR;

  public boolean atLeast(Severity other) {
    return compareTo(other) >= 0;
  }
}
