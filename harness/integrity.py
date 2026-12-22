DEFAULTS = {"min_successful_queries": 1}


class IntegrityConfigError(ValueError):
    pass


def integrity_config(min_successful_queries=None):
    value = DEFAULTS["min_successful_queries"] if min_successful_queries is None else min_successful_queries
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise IntegrityConfigError(f"min_successful_queries must be a whole number >= 0, not {value!r}")
    return {"min_successful_queries": value}


def succeeded(query):
    return not query.get("error")


def why_refused(ran, ok, needed):
    if not ran:
        return "no query ran: the close rests on the alert text alone"
    if not ok:
        return f"all {ran} queries errored: nothing retrieved supports the close"
    return f"{ok} of {ran} queries succeeded; {needed} required"


def check(verdict, queries, config=None):
    needed = (config or DEFAULTS)["min_successful_queries"]
    ran = len(queries)
    ok = sum(1 for query in queries if succeeded(query))
    result = {"passed": True, "queries": ran, "succeeded": ok, "required": needed, "reason": None}
    if verdict == "false_positive" and ok < needed:
        result.update(passed=False, reason=why_refused(ran, ok, needed))
    return result
