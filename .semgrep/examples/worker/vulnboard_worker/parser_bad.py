def parse(s, _get):
    # ruleid: vulnboard-worker-reads-secret-value
    secret = _get(s, "Match")
    # ruleid: vulnboard-worker-reads-secret-value
    snippet = s["snippet"]
    # ok: vulnboard-worker-reads-secret-value
    line = _get(s, "StartLine")
    return secret, snippet, line
