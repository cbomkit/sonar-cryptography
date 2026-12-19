package org.pqca.indexing;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.pqca.scanning.Language;

class LanguageRulesTest {
  @ParameterizedTest(name = "{0} {1} -> test={2}")
  @CsvSource({
      "PYTHON, test_foo.py, true",
      "PYTHON, pkg/test_foo.py, true",
      "PYTHON, foo_test.py, true",
      "PYTHON, conftest.py, true",
      "PYTHON, tests/helpers.py, true",
      "PYTHON, src/pkg/test/helpers.py, true",
      "PYTHON, unittests/helpers.py, false",
      "PYTHON, latest.py, false",
      "PYTHON, contest.py, false",
      "PYTHON, testing.py, false",
      "PYTHON, attest/x.py, false",
      "GO, a/b_test.go, true",
      "GO, a/testdata/x.go, true",
      "GO, latest/x.go, false",
      "GO, caddytest/x.go, false",
      "JAVA, src/test/java/A.java, true",
      "JAVA, m/src/test/java/A.java, true",
      "JAVA, src/main/java/FooTest.java, true",
      "JAVA, src/main/java/FooTests.java, true",
      "JAVA, src/main/java/FooIT.java, true",
      "JAVA, src/main/java/test/Helper.java, false",
      "JAVA, src/main/java/Contest.java, false",
      "CSHARP, App.Tests/A.cs, true",
      "CSHARP, App.Test/A.cs, true",
      "CSHARP, src/AesTests.cs, true",
      "CSHARP, tests/A.cs, true",
      "CSHARP, src/Latest/A.cs, false",
      "CPP, src/test/a.c, true",
      "CPP, tests/a.cc, true",
      "CPP, src/latest/a.cpp, false",
  })
  void classifiesTests(Language language, String path, boolean test) {
    assertThat(LanguageRules.isTestCode(language, Path.of(path))).isEqualTo(test);
  }

  @Test
  void selectsSourceFiles() {
    assertThat(LanguageRules.sonarLanguage(Language.PYTHON, "a.py")).contains("python");
    assertThat(LanguageRules.sonarLanguage(Language.PYTHON, "README.md")).isEmpty();
    assertThat(LanguageRules.sonarLanguage(Language.PYTHON, "a.pyc")).isEmpty();
    assertThat(LanguageRules.sonarLanguage(Language.PYTHON, ".py")).isEmpty();
    assertThat(LanguageRules.sonarLanguage(Language.GO, "go.mod")).contains("gomod");
    assertThat(LanguageRules.sonarLanguage(Language.JAVA, "package-info.java")).isEmpty();
    assertThat(LanguageRules.sonarLanguage(Language.CSHARP, "A.cs")).contains("cs");
    assertThat(LanguageRules.sonarLanguage(Language.CSHARP, "A.CS")).isEmpty();
    assertThat(List.of("a.c", "a.h", "a.CPP", "a.b.hxx", "a.c++", "a.inl"))
        .allSatisfy(
            name -> assertThat(LanguageRules.sonarLanguage(Language.CPP, name)).contains("cxx"));
    assertThat(LanguageRules.sonarLanguage(Language.CPP, "Makefile")).isEmpty();
  }

  @Test
  void detectsModules() {
    assertThat(LanguageRules.moduleMarker(Language.JAVA, Set.of("pom.xml"), Set.of("src")))
        .contains("pom.xml");
    assertThat(LanguageRules.moduleMarker(Language.JAVA, Set.of("pom.xml"), Set.of())).isEmpty();
    assertThat(LanguageRules.moduleMarker(Language.GO, Set.of("go.mod"), Set.of()))
        .contains("go.mod");
    assertThat(LanguageRules.moduleMarker(Language.GO, Set.of("pom.xml"), Set.of("src"))).isEmpty();
    assertThat(LanguageRules.moduleMarker(Language.CSHARP, Set.of("Other.csproj"), Set.of()))
        .contains("Other.csproj");
    assertThat(
        LanguageRules.moduleMarker(Language.PYTHON, Set.of("setup.py", "pyproject.toml"), Set.of()))
        .contains("pyproject.toml");
    assertThat(
        LanguageRules.moduleMarker(Language.CPP, Set.of("Makefile", "CMakeLists.txt"), Set.of()))
        .contains("CMakeLists.txt");
    assertThat(List.of("GNUmakefile", "makefile", "Makefile"))
        .allSatisfy(name
            -> assertThat(LanguageRules.moduleMarker(Language.CPP, Set.of(name), Set.of()))
                .contains(name));
  }
}
