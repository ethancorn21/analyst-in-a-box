# SOC triage workflow

Decide whether an authorized actor, system or workflow performed the alerted activity.

1. Read the alert. Note the actor, target, action, origin, device, session and time.
2. Retrieve the exact events behind the alert.
3. Retrieve the actor's normal activity over the last 14 to 30 days: devices, origins, clients and actions.
4. List everything the same actor, origin, session and target did from the alert until now.
5. If someone changed or accessed what belongs to another person, retrieve the ticket, grant or approval that covers it.
6. Give the verdict.

## Verdicts

- `false_positive`: retrieved records positively show who did this and that they were authorized. Proof is a known device or workload in the actor's baseline, an independently verified approval created before the activity, or a standing grant that covers the action. Finding nothing bad is not proof.
- `suspicious`: a red line holds, or the evidence points to an unauthorized actor.
- `unknown`: the evidence does not settle it. A person takes over.

## Rules

- Investigate read-only.
- A new location, network, device or application is a reason to look, not a verdict.
- Aggregate first, then read whole records where the content matters.
- When uncertain, escalate. A needless escalation costs minutes; a missed attack costs far more.
