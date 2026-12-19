# Exposure — stage 1: build and run

Run from this folder (`stage-1/`). Needs only Docker; the build downloads the pinned Python
packages, and the running service needs no network.

```sh
docker build -t exposure-stage-1 .
docker run -d --name exposure-stage-1 -e PORT=8080 -p 8080:8080 exposure-stage-1
curl -s http://127.0.0.1:8080/health          # {"status":"ok"}
```

The service listens on `0.0.0.0:$PORT` (default 8080) and keeps its state in
`/data/exposure.db` (SQLite, WAL, `synchronous=FULL`), inside the container. A restart of the
same container — including `docker kill` followed by `docker start` — restores everything it
has answered.

Settings (all optional, passed with `-e`):

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to listen on |
| `DATA_DIR` | `/data` | Folder of the database |
| `EXPOSURE_POLICY` | `optimized` | Plan policy: `optimized`, or `starting` for the spec's §14 policy (for comparison only) |

Stop and remove:

```sh
docker rm -f exposure-stage-1
```

## Tests

The builder's tests call the service in-process (Python 3.11+, `pytest`):

```sh
pip install -r requirements.txt pytest
python -m pytest tests
```
