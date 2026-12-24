# Who plays which role

All three GitHub accounts below belong to one person (KB). Using them exercises the review and sign-off gates, but it is **not independent review**: a real client or a second person must replace the second reviewer and the compliance approver before this counts as separation of duties.

| Role | Account | Team | Used for |
|---|---|---|---|
| Author | `c2pig` | platform-foundation | Opens PRs (agents push as this account) |
| Second reviewer | `c2pigisme` | platform-foundation | Approves PRs. Agents may approve as this account (KB's standing rule) |
| Compliance approver | `kbtan001` | compliance | Sign-off on compliance-gated steps. **Agents never act as this account for compliance or production sign-offs**; KB does these |

Rules:

1. An author does not approve their own PR; the reviewer account is a different account from the author.
2. Staging and production promotion sign-offs and compliance approvals are given by KB, not by agents.
3. Rulesets (required reviews, required teams) are set separately by the org owner. This file records the intended mapping only.

To replace an account with a real person: add them to the team, remove the placeholder, and update this table in the same PR.
