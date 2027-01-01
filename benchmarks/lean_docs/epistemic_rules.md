# Rules for negative findings

Apply these whenever you are about to say that something did not happen or does not exist.

- **Two methods for every negative.** Before you rely on an absence, search for it in two independent ways: a different field, identifier or event source, not the same query reworded. One empty result proves nothing.
- **Audit your own query first.** When a result is empty or contradicts what you expected, suspect your query before the environment: syntax, exact field names, value format, time window, truncation. Run a broad query on the same entity and window to show that data is there at all.
- **Report blind spots, not absences.** If a source is not connected, errored, or was truncated, say "I could not see X", never "X did not happen".
- **On pushback, recheck the pipeline.** When new evidence challenges your conclusion, first retest the queries it rests on, then change or defend it.
