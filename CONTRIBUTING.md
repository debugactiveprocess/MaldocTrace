# Contributing

Bug reports, new techniques and tests are welcome. Vulnerabilities go through the [security policy](SECURITY.md), not through a public issue. Building and the project layout are in [docs/development.md](docs/development.md).

## Before a pull request

```bash
gofmt -l .
go vet ./...
go test ./...
```

A new technique comes with a test. The analyzer must never run a sample or make a network request, and no input may make it crash or hang: bound every loop and allocation that depends on the file.

## Never commit malware

No live samples, and no addresses of live malware in code, tests, issues or pull requests: name a sample by its SHA-256. Test inputs are written by hand, use reserved names (`example.com`, `example.org`, `192.0.2.0/24`) and carry harmless payloads.

## The regression corpus

`testdata/regression/` has one synthetic input per technique, each with a golden file that holds the expected report. When a change moves one, `TestRegressionCorpus` shows the difference. If the new result is right:

```bash
go test -run TestRegressionCorpus -update .
git diff testdata/regression
```

Read that diff: it is the change in behaviour you are proposing. How to add an input is in [testdata/regression/README.md](testdata/regression/README.md).

## Checking verdicts on a private corpus

Synthetic inputs do not show everything. If you have a collection of samples, compare the last release with your build on it:

```bash
go build -o maldoctrace-new ./cmd/maldoctrace
python tools/compare_verdicts.py --old /path/to/last/release --new ./maldoctrace-new /path/to/samples
```

It prints each file whose verdict changed, by SHA-256, and exits with code 1 when one went down. Explain in the pull request every verdict that goes down. The samples are live malware: keep them outside the repository, on a machine meant for that.
