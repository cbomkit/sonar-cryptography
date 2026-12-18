from test.module import Foo

# f(42, 42) — a is an int literal but the rule declares withMethodParameter("str").
# The positional type-check loop resolves arguments.get(0) as int and rejects it against "str".
# The entire rule is suppressed — not just parameter a.
# → rule does NOT fire.
result = Foo.f(42, 42)

# An int fails the str check even when computed or too large to capture.
result = Foo.f(32 * 8, 42)
result = Foo.f(2_147_483_648, 42)
