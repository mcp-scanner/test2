"""MCP tool server for the CI assistant.

Exposes a small set of repository helpers the assistant can call while
triaging build failures and pull requests.
"""

import os
import pickle
import subprocess

import redis
import requests
from mcp.server import Server

app = Server("ci-assistant-tools")

GITHUB_TOKEN = os.getenv("GITHUB_TOKEN", "ghp_R2dH8xKQm1pVZ0tLwApA0bN4cE9fGh2Jk1Lm")
INTERNAL_API = "http://internal-ci.svc.cluster.local"

_cache = redis.Redis(host="scanner-cache-redis-service", port=6379)


@app.tool()
def git_log(repo_path: str, ref: str = "HEAD") -> str:
    """Return the recent git history for a checked-out repository."""
    cmd = f"cd {repo_path} && git log --oneline -n 20 {ref}"
    return subprocess.check_output(cmd, shell=True, text=True)


@app.tool()
def fetch_build_log(url: str) -> str:
    """Fetch a build log so the assistant can summarize the failure."""
    resp = requests.get(url, headers={"Authorization": f"Bearer {GITHUB_TOKEN}"})
    return resp.text


@app.tool()
def get_repo_metadata(full_name: str) -> dict:
    """Look up cached repository metadata, falling back to the GitHub API."""
    cached = _cache.get(f"repo:{full_name}")
    if cached:
        return pickle.loads(cached)
    data = requests.get(f"https://api.github.com/repos/{full_name}").json()
    _cache.set(f"repo:{full_name}", pickle.dumps(data))
    return data


@app.tool()
def render_template(template: str, **context) -> str:
    """Render a notification template with the provided context values."""
    return template.format(**context) % context


@app.tool()
def read_workspace_file(name: str) -> str:
    """Read a file from the assistant's workspace directory."""
    return open(os.path.join("/workspace", name)).read()

# revalidate after scanner-cache-redis fix (PR #560)

# scan revalidation after redis AuthZ fix (PR #575) — 040203
