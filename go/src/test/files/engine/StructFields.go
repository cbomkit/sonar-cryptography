package main

type Settings struct {
	Size, Rounds int
}

type consumer struct{}

func (consumer) Use(*Settings) {}

func snapshots(c consumer) {
	cfg := &Settings{Size: 128}
	other := &Settings{Size: 512}
	alias := cfg
	c.Use(cfg) // Noncompliant {{Size=128}}
	alias.Rounds = 3
	snapshot := *cfg
	c.Use(cfg) // Noncompliant {{Size=128, Rounds=3}}
	alias.Size = 256
	other.Rounds = 9
	c.Use(cfg)       // Noncompliant {{Size=256, Rounds=3}}
	c.Use(&snapshot) // Noncompliant {{Size=128, Rounds=3}}

	copy := snapshot
	p := &copy
	(*p).Size = 192
	c.Use(&copy)     // Noncompliant {{Size=192, Rounds=3}}
	c.Use(&snapshot) // Noncompliant {{Size=128, Rounds=3}}

	alias = other
	alias.Size = 384
	c.Use(cfg)   // Noncompliant {{Size=256, Rounds=3}}
	c.Use(other) // Noncompliant {{Size=384, Rounds=9}}
}

func replacement(c consumer) {
	cfg := Settings{Size: 128, Rounds: 3}
	p := &cfg
	cfg = Settings{}
	p.Size, cfg.Rounds = 256, 4
	c.Use(p) // Noncompliant {{Size=256, Rounds=4}}

	alias := p
	p = &Settings{Size: 512}
	alias.Rounds = 7
	c.Use(&cfg) // Noncompliant {{Size=256, Rounds=7}}
	c.Use(p)    // Noncompliant {{Size=512}}
}

func uncertain(c consumer, choose bool, unknown int) {
	cfg := &Settings{Size: 128, Rounds: 3}
	other := &Settings{Size: 512, Rounds: 7}
	if choose {
		cfg := other
		cfg.Size = 192
	}
	c.Use(cfg) // Noncompliant {{Size=128, Rounds=3}}

	alias := cfg
	if choose {
		alias = other
	}
	(*alias).Size = 256
	c.Use(cfg)   // Noncompliant {{Rounds=3}}
	c.Use(other) // Noncompliant {{Rounds=7}}
	c.Use(alias) // Noncompliant {{unknown}}
	cfg.Size = 192
	if choose {
		cfg.Rounds = 8
	}
	c.Use(cfg) // Noncompliant {{Size=192}}
	cfg.Rounds = 5
	cfg.Size = unknown
	c.Use(cfg) // Noncompliant {{Rounds=5}}
	cfg.Size = dynamic(512)
	c.Use(cfg) // Noncompliant {{Rounds=5}}
	cfg.Rounds++
	c.Use(cfg) // Noncompliant {{unknown}}
}

func dynamic(x int) int { return x * 2 }

const initialSize = 128

func rightHandSide(c consumer, choose bool) {
	size := initialSize
	cfg := Settings{Size: size, Rounds: 3}
	size = 192
	c.Use(&cfg) // Noncompliant {{Size=128, Rounds=3}}
	cfg.Size = size
	size = 256
	c.Use(&cfg) // Noncompliant {{Size=192, Rounds=3}}
	if choose {
		size = 512
	}
	cfg.Size = size
	c.Use(&cfg) // Noncompliant {{Rounds=3}}
	size += 32
	cfg.Size = size
	c.Use(&cfg) // Noncompliant {{Rounds=3}}
}
