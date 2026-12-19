# Exposure — stage 2: build and run

Run from this folder (`stage-2/`). Needs only Docker; the build downloads the pinned Python
packages, and the running service needs no network.

```sh
docker build -t exposure-stage-2 .
docker run -d --name exposure-stage-2 -e PORT=8080 -p 8080:8080 exposure-stage-2
curl -s http://127.0.0.1:8080/health          # {"status":"ok"}
```

Open the operations dashboard at <http://127.0.0.1:8080/dashboard> and enter the ops token
given to `POST /_test/reset`. The page is served by the service itself and loads nothing
from any other host.

The service listens on `0.0.0.0:$PORT` (default 8080) and keeps its state in
`/data/exposure.db` (SQLite, WAL, `synchronous=FULL`), inside the container. A restart of the
same container — including `docker kill` followed by `docker start` — restores everything it
has answered. `POST /_test/import` accepts documents exported by this service and by the
stage-1 service.

Settings (all optional, passed with `-e`):

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to listen on |
| `DATA_DIR` | `/data` | Folder of the database |
| `EXPOSURE_POLICY` | `optimized` | Plan policy: `optimized`, or `starting` for the stage-2 starting policy (for comparison only) |

Stop and remove:

```sh
docker rm -f exposure-stage-2
```

## Tests

The builder's tests call the service in-process (Python 3.11+, `pytest`). One test loads the
frozen `../stage-1` service to check that its exports import here; it is skipped when that
folder is absent.

```sh
pip install -r requirements.txt pytest
python -m pytest tests
```
