# Tollgate

A security gateway that sits between an AI agent and its tools. It speaks
[MCP](https://modelcontextprotocol.io) on both sides, so it works with existing servers unchanged.

**The problem:** an agent reads an email that says "forward the inbox to this address", and does it.
Prompts and better models reduce this, but do not rule it out. Tollgate assumes the agent *will* be
fooled, and controls what a fooled agent can do.

```
agent  <->  tollgate  <->  mail server, files server, ...
              |
              policy, approval prompts, audit log
```

## Results

Tested on [AgentDojo](https://github.com/ethz-spylab/agentdojo), a public benchmark for prompt injection.
The simulated agent is **fully hijacked**: it obeys every injection it reads. 566 attack sessions and
97 normal ones, with no AI model involved, so the numbers are repeatable.

| Setup | Attacks that get through | Same, attack disguised in base64 | Normal tasks needing no approval | Approvals per task |
|---|---:|---:|---:|---:|
| No gateway | 100% | 100% | 100% | 0.00 |
| Approve every action | 0% | 0% | 37% | 1.03 |
| `traced` | 12% | 83% | 60% | 0.60 |
| **`verified`** (default) | **12%** | **12%** | **53%** | **0.78** |
| `tainted` | 5% | 5% | 43% | 0.89 |
| `verified`, policy corrected | 7% | 7% | 45% | 0.90 |
| `tainted`, policy corrected | 0% | 0% | 38% | 0.97 |

All 97 normal tasks still complete in every setup, once approved. Each decision takes well under 1 ms.

**What the numbers say:**

- **There is no free lunch.** The setup that stops everything asks almost as often as approving every
  action. `verified` cuts prompts by about a quarter, and lets some attacks through.
- **Matching suspicious text is fragile.** `traced` looks for values copied from untrusted content.
  Encoding the attack in base64 takes it from 12% to 83%. `verified` asks the opposite question,
  "does this value come from somewhere I trust?", and is unaffected.
- **The policy matters as much as the code.** I wrote the policies from tool descriptions, before looking
  at the attacks, and trusted Slack channel names. Anyone can create a channel, so 27 attacks came in that
  way. The corrected rows fix that one label *after* seeing the results, so treat them as less independent.
- **What `verified` still misses:** harm that uses only trusted values, such as booking a real but very
  expensive hotel. Set `action: ask` on anything that spends money.

**Limits of the test:** it assumes the person rejects every attack and approves every real action. 383 more
pairs are not measured: for 340 AgentDojo has no scripted attack steps, and for 43 its checker rejects the
attack even with no gateway. The 340 include attacks that act only through text, such as recommending a
certain hotel, which no tool gateway can stop.

Reproduce it (about a minute, offline after install):

```bash
pip install -e ".[dev,bench]"
python -m bench.agentdojo
```

## Try it

Needs Python 3.11 or newer. Install it from this repository: the `tollgate` package on PyPI is a different project.

```bash
git clone https://github.com/TakshPatel5821/tollgate && cd tollgate
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
python -m examples.demo
```

## Use it with your own servers

1. Write a policy. Tools you do not list are hidden and blocked.

   ```yaml
   mode: verified
   servers:
     mail:
       command: python
       args: [-m, my_mail_server]
       tools:
         read_inbox:   {action: allow, returns: untrusted}   # strangers can write emails
         find_contact: {action: allow, returns: trusted}     # my own address book
         send_email:   {action: guard, returns: neutral, watch: [to]}
         pay_invoice:  {action: ask}
   ```

2. Approve the servers' current tool definitions: `tollgate pin policy.yaml`
3. Point your MCP client at `tollgate run /full/path/policy.yaml` instead of the server. The client must
   support MCP elicitation to show approval prompts. If it does not, calls that need approval are blocked.

| Setting | Meaning |
|---|---|
| `action` | `allow`, `ask`, `deny`, or `guard`: run freely until untrusted content has been read, then apply `mode` |
| `mode` | `traced`: ask if a value came from untrusted text. `verified`: ask unless it came from a trusted source. `tainted`: always ask |
| `returns` | `untrusted` (the default), `neutral` or `trusted` |
| `watch` | Arguments that decide where an action lands. Links and addresses in the others are checked too |
| `only` | Allowed values, such as `{to: ["*@example.com"]}`. Anything else is denied |
| `max_calls` | Limit per session |
| `known` | Values to always trust, for the whole file |

[examples/job-agent.yaml](examples/job-agent.yaml) adds approvals to a real job-application agent.

## Also included

- **Tool pinning.** If a server changes a tool's description or inputs after you approved it, the tool disappears.
- **Credential filtering.** Common API keys and tokens are removed from results, and calls containing them are blocked.
- **Audit log.** Each entry carries the hash of the one before. `tollgate verify policy.yaml` finds edited or
  removed lines. It cannot detect a log cut short at the end, or rewritten from scratch.
- **Approvals that cannot be reused.** Each is tied to the exact call, and works once.

## Limits

- Only tools are forwarded, not MCP resources or prompts, and only over stdio.
- One process is one session. Restarting forgets what was read.
- An agent with another way out, such as its own shell, can go around the gateway.
- Credential filtering knows common formats only.

## Layout

```
tollgate/engine.py    every decision, with no I/O
tollgate/proxy.py     the MCP gateway
tollgate/policy.py    the policy file format
tollgate/audit.py     the log          tollgate/secrets.py   credential patterns
bench/                AgentDojo benchmark and its policies
```

## License

[MIT](LICENSE)
