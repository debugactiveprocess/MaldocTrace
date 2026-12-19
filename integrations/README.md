# Integrations

Ready-made ways to run MaldocTrace inside other platforms. All of them use the
same JSON report as the command line; nothing is executed and no network
request is made by the analysis.

| What | Where | How it runs MaldocTrace |
|---|---|---|
| HTTP service | `maldoctrace serve` | built into the binary |
| Container image | [`Dockerfile`](../Dockerfile), `ghcr.io/debugactiveprocess/maldoctrace` | the static binary on `scratch` |
| Cortex analyzer (TheHive) | [`cortex/`](cortex) | the `maldoctrace` Python package, or a running service |
| Assemblyline 4 service | [`assemblyline/`](assemblyline) | the `maldoctrace` Python package |

## HTTP service

```
maldoctrace serve --listen 127.0.0.1:8080
curl --data-binary @sample.doc "http://127.0.0.1:8080/analyze?name=sample.doc"
curl -F file=@sample.doc "http://127.0.0.1:8080/analyze?format=stix"
curl http://127.0.0.1:8080/health
```

- `POST /analyze` takes the file as the request body or as the `file` part of a
  multipart form and answers with the JSON report. Query parameters: `format`
  (`json`, `text`, `stix`, `misp`), `name`, `password` (repeatable), `timeout`
  (a duration, at most the service's `--timeout`). The verdict is also in the
  `X-MaldocTrace-Verdict` header.
- Errors are JSON (`{"error": "..."}`): 400 bad request, 401 wrong token,
  413 file over `--max-size`, 503 with `Retry-After` when every worker is busy
  and the queue is full.
- It listens on localhost unless told otherwise. Set the `MALDOCTRACE_TOKEN`
  environment variable to require `Authorization: Bearer <token>`; do that, or
  put it behind your own gateway, before listening on another address. There
  is no TLS: terminate it in front of the service.
- The service only listens. It opens no outbound connection and writes nothing
  to disk, so it can run with no network route out and a read-only file system.

## Container image

```
docker run --rm -p 127.0.0.1:8080:8080 ghcr.io/debugactiveprocess/maldoctrace
docker run --rm --network none -v "$PWD:/data:ro" ghcr.io/debugactiveprocess/maldoctrace analyze /data/sample.doc
```

The image holds the static binary only (no shell), runs as an unprivileged
user and starts `serve --listen 0.0.0.0:8080` by default; any other command
line replaces it. Hardened run:

```
docker run --rm --read-only --cap-drop ALL --security-opt no-new-privileges \
  -e MALDOCTRACE_TOKEN -p 127.0.0.1:8080:8080 ghcr.io/debugactiveprocess/maldoctrace
```

## Cortex analyzer

Copy `cortex/MaldocTrace` into your analyzers directory (and
`cortex/thehive-templates/MaldocTrace_1_0` into TheHive's report templates),
then `pip install -r MaldocTrace/requirements.txt`. The analyzer takes `file`
observables and returns:

- taxonomies: `MaldocTrace:Verdict`, `Commands`, `Indicators`;
- the verdict with its reasons, the recovered commands, static findings,
  decoded payloads, ATT&CK techniques, the code similarity hash and the
  execution chain, for the file and for every file found inside it;
- URLs, domains, IP addresses, hashes, registry keys and user agents as
  observables (at most `max_artifacts`).

By default it runs the binary that the `maldoctrace` package installs. Set
`service_url` (and `service_token`) to send the file to a running
`maldoctrace serve` instead.

## Assemblyline service

```
cd integrations/assemblyline
docker build -t <registry>/debugactiveprocess/assemblyline-service-maldoctrace:<tag> .
```

Then add the service with `service_manifest.yml`. It reports the verdict as a
scored heuristic (malicious 1000, suspicious 300) with the ATT&CK techniques,
the commands, findings, payloads and indicators as tagged sections, the full
JSON report as a supplementary file, and adds the recovered payloads and
dropped files as extracted files so the other services analyse them.
Submission parameters: `passwords` (comma separated) and `extract_payloads`.

The `accepts` pattern in the manifest lists Assemblyline file types; adjust it
to your deployment.

## Tests

```
python -m unittest discover -s integrations -p "test_*.py"
```

covers the report mappers of both integrations without either platform.
