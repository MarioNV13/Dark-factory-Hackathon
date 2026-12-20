# Exposure — stage 3: build and run

Run from this folder (`stage-3/`). Needs only Docker; the build downloads the pinned Python
packages, and the running service needs no network.

```sh
docker build -t exposure-stage-3 .
docker run -d --name exposure-stage-3 -e PORT=8080 -p 8080:8080 exposure-stage-3
curl -s http://127.0.0.1:8080/health          # {"status":"ok"}
```

Open the operations dashboard at <http://127.0.0.1:8080/dashboard> and enter the ops token
given to `POST /_test/reset`. The page is served by the service itself and loads nothing
from any other host.

The service listens on `0.0.0.0:$PORT` (default 8080) and keeps its state in
`/data/exposure.db` (SQLite, WAL, `synchronous=FULL`), inside the container. A restart of the
same container — including `docker kill` followed by `docker start` — restores everything it
has answered, including what releases require and the history that `as_of` reads.

Stage 3 adds:

* `requires` on `POST /releases` (shown on every release record, `[]` when none);
* `via` on every exposure;
* `as_of=<day>` on `GET /exposures`, `GET /summary` and `GET /deployments/{id}`;
* plans that keep every requirement of or on an upgraded package holding (rule 3), and that
  leave slots unused only when no set of upgrades of one deployment would close an exposure
  (rule 4);
* `POST /_test/import` of documents exported by the stage-1 and stage-2 services (reads of
  the past then start at the document's highest day) as well as by this one.

Settings (all optional, passed with `-e`):

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to listen on |
| `DATA_DIR` | `/data` | Folder of the database |
| `EXPOSURE_POLICY` | `optimized` | Plan policy: `optimized`, or `starting` for the stage-3 starting policy (for comparison only) |

Stop and remove:

```sh
docker rm -f exposure-stage-3
```

## Tests

The builder's tests call the service in-process (Python 3.11+, `pytest`). Two tests load the
frozen `../stage-1` and `../stage-2` services to check that their exports import here; they
are skipped when those folders are absent. One more imports the kept stage-2 export
fixture from `../../checks/` when it is present.

```sh
pip install -r requirements.txt pytest
python -m pytest tests
```
