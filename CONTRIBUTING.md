# Contributing

Internal document revision: rev.1. Last edited: 2026-12-26T01:15:42Z.

Open an issue before a large change. Then, for each pull request:

1. Run `gofmt`, `go vet ./...` and `go test -race ./...`.
2. Run `tests/qualification/qualify.sh all` if you touched an adapter, a pin or the qualification itself.
3. Run `tests/rootless/run.sh .qualification/out` for changes to `gccontainers`. It needs an ordinary login on Linux.
4. Include a test that fails without your change.
5. Say plainly what you did not test.

Do not commit upstream source, binaries, credentials, or details of private infrastructure.

`go.mod` lists a few modules nothing imports directly. They hold indirect dependencies at versions without known advisories, and `go mod tidy` removes them. Put them back if you run it.

Contributions are accepted under Apache-2.0.
