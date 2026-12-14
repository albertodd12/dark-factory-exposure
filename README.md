# Dark Factory — Exposure

Team: Dark Factory Muse (solo). Track: exposure.

A band of three coding-agent seats in BAND Desktop built the Exposure
service in four stages. Each `stage-N/` folder is a complete, buildable
service for that stage: its own `Dockerfile`, `RUN.md` and source
(Python standard library only, no outbound network at run time).

## How to read this repository

- `mandates/` — one generic mandate per seat, named after the seat.
- `FACTORY.md` — how the factory works, design choices, costs, failures.
- `room.json` — the BAND room log of the submitted run.
- `usage.json` — model usage report (see FACTORY.md; seats run on a
  harness the usage tool does not read, so usage is reported there).
- `stage-1/` … `stage-4/` — the service at each stage, each with a
  `selfcheck*.py` the band ran against it. Later stages carry their own
  additional self-checks; every stage passes all self-checks up to its own.

## Run a stage

```sh
cd stage-4
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
```

State is kept in `/app/data/state.jsonl` inside the container and
survives a restart.
