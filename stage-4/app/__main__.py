"""`python -m app`: serve on 0.0.0.0:$PORT."""
import os

import uvicorn

if __name__ == "__main__":
    uvicorn.run("app.main:app", host="0.0.0.0", port=int(os.environ.get("PORT", "8080")),
                workers=1, lifespan="on", access_log=False, log_level="warning",
                timeout_keep_alive=30)
