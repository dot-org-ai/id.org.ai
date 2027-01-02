# id.org.ai

Let people and agents prove who they are and whom they represent across applications.

**For:** People delegating access, agents acting for them and applications verifying each request.\
**Done when:** An online check accepts a valid delegation, then rejects its next use after revocation while unrelated grants still work.\
**Not here:** Agent personalities, team assignments and the application’s decision to permit a business action.

**Focus:** Verify the issuer, client, audience, resource and current grant for one request. Report the offline token lifetime separately.

**Counterexample:** Withdraw one grant. A successful online retry, a successful refresh or loss of a second application’s independent grant fails the check.

Start with the [roadmap](ROADMAP.md) and [repository rules](AGENTS.md). Review who gains or loses access, affected clients and rollback before merging. Use test identities. Keep credentials and security-sensitive findings out of public issues. Deployment requires separate authorization.

## You are the orchestrator

Check open work and choose one local outcome. Give a fresh contributor only the relevant inputs, allowed files, budget, expected result and one case that must fail.

Choose one mode. **Plan** defines the check. **Architecture** compares designs. **Simplify** proposes a removal with evidence of safety. Only **Implement** may edit assigned files. **Review** challenges the change. **Verify** tests the outcome.

Use a separate reviewer for the exact revision. Keep the original acceptance check independent of the author. Follow local tracking and delivery rules. Release approval stays separate.

Return the revision, evidence and first blocker. Route outside work to its owner with the smallest permitted example and expected versus actual behavior. Stop repeating an unchanged failure. Escalate decisions beyond your authority with a recommendation.
