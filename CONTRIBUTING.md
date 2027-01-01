# Contributing to AuthChain

Open an issue before starting anything larger than a small fix, so the approach
can be agreed first. Design changes are recorded under
[`docs/designs/`](docs/designs/).

## Checks

Use the Go version in `go.mod`. Before opening a pull request, run:

```sh
gofmt -l .
go vet ./...
go test -race ./...
golangci-lint run
```

## Pull requests

- Branch from `main` and keep each pull request to one change.
- A code owner must approve it, and all review conversations must be resolved.
- Pull requests are squash merged.

## Sign your commits

Contributions are accepted under the
[Developer Certificate of Origin](https://developercertificate.org/). Add a
sign-off to each commit with `git commit -s`.

## Security and conduct

Report vulnerabilities as described in [SECURITY.md](SECURITY.md). Everyone
taking part is expected to follow the [Code of Conduct](CODE_OF_CONDUCT.md).
