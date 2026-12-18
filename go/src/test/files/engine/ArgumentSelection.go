package main

type Settings struct {
	Size, Rounds int
}

type consumer struct{}

func (consumer) Use(*Settings) {}

func named(name string, s *Settings) *Settings { return s }

func other(s *Settings) *Settings { return s }

func selected(c consumer) {
	c.Use(named("aes", &Settings{Size: 128})) // Noncompliant {{Size=128}}

	// The selected local is still traced to the struct it holds at the call.
	cfg := &Settings{Size: 256, Rounds: 3}
	c.Use(named("aes", cfg)) // Noncompliant {{Size=256, Rounds=3}}
}

func unselected(c consumer) {
	c.Use(&Settings{Size: 128})        // Noncompliant {{unknown}}
	c.Use(other(&Settings{Size: 192})) // Noncompliant {{unknown}}
	c.Use(named("aes"))                // Noncompliant {{unknown}}

	// The selector receives the argument as written, a local, so it selects nothing.
	wrapped := named("aes", &Settings{Size: 512})
	c.Use(wrapped) // Noncompliant {{unknown}}
}
