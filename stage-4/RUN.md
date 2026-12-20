# Exposure — stage 4: build and run

Run from this folder (`stage-4/`). Needs only Docker; the build downloads the pinned Python
packages, and the running service needs no network.

```sh
docker build -t exposure-stage-4 .
docker run -d --name exposure-stage-4 -e PORT=8080 -p 8080:8080 exposure-stage-4
curl -s http://127.0.0.1:8080/health          # {"status":"ok"}
```

Open the operations dashboard at <http://127.0.0.1:8080/dashboard> and enter the ops token
given to `POST /_test/reset`. The page is served by the service itself and loads nothing
from any other host.

The service listens on `0.0.0.0:$PORT` (default 8080) and keeps its state in
`/data/exposure.db` (SQLite, WAL, `synchronous=FULL`), inside the container. A restart of the
same container — including `docker kill` followed by `docker start` — restores everything it
has answered: amendments, withdrawals, late scans, acceptances, and the order in which it
accepted every request, which `known` reads.

Stage 4 adds:

* `POST /advisories/{id}/amendments` (new `ranges` and/or `severity`) and
  `POST /advisories/{id}/withdrawal`; advisory records carry `amended_day` and
  `withdrawn_day`; a withdrawn advisory refuses changes and flags with `409 withdrawn`;
* `since` on `POST /advisories/{id}/exploited`;
* scans dated up to 14 days before the highest accepted day, which rewrite the days they
  cover (other requests still may not go back in time);
* fix-by days that follow the advisory's severity on the day read;
* `known=<day>` with `as_of` on `GET /exposures` and `GET /summary`: the day as it was known
  at the end of day `known`;
* `POST /acceptances` (a team for its own deployments, or ops); exposures carry
  `accepted_until`, and an accepted exposure is not overdue, weighs nothing and is not
  counted by rule 4;
* `POST /_test/import` of documents exported by the stage-1, stage-2 and stage-3 services
  (scans and `known` then start at the document's highest day) as well as by this one.

Settings (all optional, passed with `-e`):

| Variable | Default | Meaning |
|---|---|---|
| `PORT` | `8080` | Port to listen on |
| `DATA_DIR` | `/data` | Folder of the database |
| `EXPOSURE_POLICY` | `optimized` | Plan policy: `optimized`, or `starting` for the stage-4 starting policy (for comparison only) |

Stop and remove:

```sh
docker rm -f exposure-stage-4
```

## Tests

The builder's tests call the service in-process (Python 3.11+, `pytest`). Two tests load the
frozen `../stage-1` and `../stage-2` services to check that their exports import here; they
are skipped when those folders are absent. Others import the kept stage-1, stage-2 and
stage-3 export fixtures from `../../checks/` when they are present.

```sh
pip install -r requirements.txt pytest
python -m pytest tests
```
