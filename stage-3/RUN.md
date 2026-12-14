# Exposure stage 3

Build and start:

```sh
docker build -t exposure-stage-3 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-3
```

The service listens on `$PORT` (default 8080). State is kept in
`/app/data/state.jsonl` inside the container and survives a restart.
No outbound network is needed at run time.
