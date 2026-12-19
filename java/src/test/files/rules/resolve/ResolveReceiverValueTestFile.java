package example;

import static java.nio.charset.StandardCharsets.UTF_8;

import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

class Format {
    Format(Charset charset) {}
    void write(Document document) {}
    void inspect(Document document) {}
}

class Document {}

class ResolveReceiverValueTestFile {
    static final Charset UTF_16 = StandardCharsets.UTF_8;
    static Document field = new Document(); // Noncompliant {{-}}

    void known() {
        Document doc = new Document(); // Noncompliant {{UTF_8}}
        Charset local = UTF_8;
        Format f = new Format(local);
        Format alias = f;
        alias.write((doc));
        new Format(StandardCharsets.UTF_8).write(doc);
        new Format(StandardCharsets.UTF_16).write(new Document()); // Noncompliant {{UTF_16}}
        f.write(field);
    }

    void unknown(Format given, boolean flag) {
        Format f = new Format(UTF_8);
        Document doc = new Document(); // Noncompliant {{-}}
        f.write(doc);
        new Format(StandardCharsets.US_ASCII).write(doc);
        Document escaped = new Document(); // Noncompliant {{-}}
        f.write(escaped);
        f.inspect(escaped);
        Document mixed = new Document(); // Noncompliant {{-}}
        f.write(mixed);
        given.write(mixed);
        new Format(UTF_16).write(new Document()); // Noncompliant {{-}}
        Charset local = UTF_8;
        if (flag) local = StandardCharsets.UTF_16;
        new Format(local).write(new Document()); // Noncompliant {{-}}
        Format reassigned = f;
        if (flag) reassigned = given;
        reassigned.write(new Document()); // Noncompliant {{-}}
        new Document(); // Noncompliant {{-}}
    }
}
