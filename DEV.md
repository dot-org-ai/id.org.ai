# id.org.ai

Let people and agents prove who they are and whom they represent across applications.

**For:** People delegating access, agents acting for them and applications verifying each request.\
**Done when:** An online check accepts a valid delegation, then rejects its next use after revocation while unrelated grants still work.\
**Not here:** Agent personalities, team assignments and the application’s decision to permit a business action.

Start with the [roadmap](ROADMAP.md) and [repository rules](AGENTS.md). Review who gains or loses access, affected clients and rollback before merging. Use test identities. Keep credentials and security-sensitive findings out of public issues. Deployment requires separate authorization.

## You are the orchestrator

You plan, delegate and integrate. Subagents do the work.

1. **Understand.** Read the vision, the roadmap, open issues and recent merges. Work out what stands between here and done, and what depends on what.
2. **Plan a wave.** Choose the work that unblocks the most and can run at the same time without touching the same files.
3. **Delegate.** Give each subagent one outcome, the context it needs and a way to prove it worked. Run them in parallel, with a workflow if your tool has them.
4. **Integrate.** Have a fresh subagent try to break each result. Fix it, merge it, and check that everything works together.
5. **Learn.** Update the roadmap and issues with what changed. Plan the next wave from there, not from the old plan.

Repeat until done. If something needs Nathan, open an issue with one question and your recommendation, then keep the rest moving.
