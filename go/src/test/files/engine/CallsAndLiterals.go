package main

type Options struct{}
type Client struct{}

func (Client) Configure(*Options) {}

func configure(client Client) {
	client.Configure( // Noncompliant {{call}}
		&Options{}, // Noncompliant {{literal}}
	)
}
