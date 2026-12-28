package example;

class Settings {
    Settings(int size) {}
    void setSize(int size) {}
}

record Pair(Settings first, Settings second) {}

class Consumer {
    void use(Pair pair) {}
    void configured(Pair pair) {}
}

class ArgumentSelection {
    private Settings chosen;

    void selected(Consumer consumer, boolean replace) {
        Settings other = new Settings(128);
        Settings current = new Settings(192);
        Settings saved = current;
        consumer.use(new Pair(other, new Settings(256))); // Noncompliant {{256}}
        consumer.use(new Pair(other, current)); // Noncompliant {{192}}
        current = new Settings(512);
        consumer.use(new Pair(other, (current))); // Noncompliant {{512}}
        consumer.use(new Pair(other, saved)); // Noncompliant {{192}}

        if (replace) {
            current = other;
        }
        consumer.use(new Pair(other, current)); // Noncompliant {{unknown}}
    }

    void selectedReceiver(Consumer consumer) {
        Settings other = new Settings(128);
        chosen = new Settings(64);
        consumer.use(new Pair(other, chosen)); // Noncompliant {{64}}

        Settings chosen = new Settings(192);
        other.setSize(256);
        this.chosen.setSize(384);
        chosen.setSize(512);
        consumer.configured(new Pair(other, chosen)); // Noncompliant {{512}}
    }

    void unselected(Consumer consumer) {
        Pair wrapped = new Pair(new Settings(128), new Settings(256));
        consumer.use(wrapped); // Noncompliant {{unknown}}
    }
}
