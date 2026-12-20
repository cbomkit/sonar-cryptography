package main

type Options struct{}
type Client struct{}

func (Client) Apply(other, selected *Options, size int) {}
func (Client) Make() *Options                           { return nil }

func literals(c Client, choose bool) {
	first := Options{}   // Noncompliant {{assigned [128, 192]}}
	second := &Options{} // Noncompliant {{assigned [256]}}
	alias := &first
	c.Apply(second, alias, 128)
	c.Apply(alias, second, 256)
	c.Apply(nil, &first, 192)
	c.Apply(&Options{}, // Noncompliant {{inline []}}
		&Options{}, 384) // Noncompliant {{inline [384]}}

	copied := first
	c.Apply(nil, &copied, 512)
	if choose {
		alias = second
	}
	c.Apply(nil, alias, 768)
}

func factories(c Client) {
	first := c.Make()  // Noncompliant {{assigned []}}
	second := c.Make() // Noncompliant {{assigned [128]}}
	c.Apply(first, second, 128)
}

func replacements(c Client) {
	cfg := &Options{} // Noncompliant {{reassigned [128, 192]}}
	alias := cfg
	c.Apply(nil, cfg, 128)
	cfg = &Options{} // Noncompliant {{reassigned [256]}}
	c.Apply(cfg, alias, 192)
	c.Apply(alias, cfg, 256)

	result := c.Make() // Noncompliant {{reassigned [384]}}
	c.Apply(nil, result, 384)
	result = c.Make() // Noncompliant {{reassigned [512]}}
	c.Apply(nil, result, 512)
}
