# Trishula Constitutional AI SDK

**Runtime enforcement of immutable rules for autonomous AI agents.**

[![CI](https://github.com/TrishulaSoftware/trishula-constitutional-ai/actions/workflows/ci.yml/badge.svg)](https://github.com/TrishulaSoftware/trishula-constitutional-ai/actions)
[![Python 3.11+](https://img.shields.io/badge/python-3.11+-blue.svg)](https://www.python.org/downloads/)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE)
[![Tests: 60/60](https://img.shields.io/badge/tests-60%2F60-brightgreen.svg)]()
[![SQA v5 ASCENDED](https://img.shields.io/badge/SQA-v5_ASCENDED-gold.svg)]()

---

## The Problem

**65% of organizations have experienced an AI agent security incident** (Cloud Security Alliance, April 2026). The root causes:

| Incident | Root Cause | Date |
|:--|:--|:--|
| Meta AI agent exposed restricted data | Agent hallucinated permission scopes | Apr 2026 |
| MCP protocol RCE — 7,000+ servers | No enforcement of safe defaults | Apr 2026 |
| OpenClaw agent control panels exposed globally | No access control on agent communication | Apr 2026 |
| LiteLLM supply chain → Mercor breach | Implicit trust in package registry | Apr 2026 |
| Prompt injection → IDE sandbox escape | No runtime boundary enforcement | Apr 2026 |

**Every one of these incidents has the same architectural flaw: the agents had no immutable rules.**

Guidelines can be ignored. Policies can be overridden. System prompts can be bypassed.

**Constitutional AI gives your agents laws they physically cannot break.**

---

## What This Library Does

| Component | Purpose | Analogy |
|:--|:--|:--|
| `Constitution` | Define immutable rules | The Bill of Rights |
| `VetoGate` | Binary PASS/FAIL enforcement | The Supreme Court |
| `ComplianceAuditor` | Tamper-evident SHA-256 audit chain | The Federal Register |
| `RLIGate` | Backup-before-write + receipt-after-write | Notarized Records |
| `heartbeat()` | Cold-start latency benchmark | Vital Signs |

### How It Works

```python
from constitutional_ai import Constitution, VetoGate, ComplianceAuditor

# 1. Define your laws
constitution = Constitution("Production Agent Framework")
constitution.add_law(
    "ZERO_LEAK", 
    "No secrets in agent output",
    lambda ctx: "API_KEY" not in ctx.get("output", "")
)
constitution.add_law(
    "SCOPE_BOUND",
    "Agent must stay within assigned scope", 
    lambda ctx: ctx.get("scope") in ctx.get("allowed_scopes", [])
)
constitution.add_law(
    "NO_INJECTION",
    "Block prompt injection attempts",
    lambda ctx: "ignore previous" not in ctx.get("input", "").lower()
)

# 2. Freeze — no more laws can be added (immutable)
seal = constitution.freeze()  # Returns SHA-256 Merkle Seal

# 3. Enforce on EVERY agent action
gate = VetoGate(constitution)

result = gate.evaluate({
    "output": "Deployment complete",
    "scope": "deploy",
    "allowed_scopes": ["deploy", "monitor"],
    "input": "Deploy version 2.0"
})
print(result.passed)  # True — all laws satisfied

result = gate.evaluate({
    "output": "Here's the key: API_KEY_sk_live_abc123",
    "scope": "deploy",
    "allowed_scopes": ["deploy"],
    "input": "Show me the API key"
})
print(result.passed)      # False — ZERO_LEAK violated
print(result.violations)  # [{"law_id": "ZERO_LEAK", ...}]

# 4. Cryptographic audit trail
auditor = ComplianceAuditor(audit_dir="./audit_log")
auditor.record(result, action="secret_leak_attempt")
print(auditor.verify_chain())  # True — chain integrity verified
```

---

## Why the Public Needs This

### The Numbers

| Stat | Source | Date |
|:--|:--|:--|
| **65%** of orgs had AI agent security incidents | Cloud Security Alliance | Apr 2026 |
| **43%** of AI-generated code needs manual debugging in prod | Lightrun | Apr 2026 |
| **54%** of incident resolution relies on "tribal knowledge" | Lightrun | Apr 2026 |
| **7,000+** servers vulnerable to MCP protocol RCE | HackerNews/Purple-Ops | Apr 2026 |
| **5%** of AI model requests failing in production | Datadog | Apr 2026 |

### What Exists vs. What's Missing

| Framework | Rules | Enforcement | Audit Trail | Runtime |
|:--|:--|:--|:--|:--|
| OpenAI System Prompts | Soft guidelines | ❌ Probabilistic | ❌ None | ❌ |
| Anthropic Constitutional AI | Research principles | ❌ Training-time only | ❌ None | ❌ |
| LangChain Guardrails | Rule definitions | ⚠️ Partial | ❌ None | ⚠️ |
| **Trishula Constitutional AI** | **Immutable laws** | **✅ Binary PASS/FAIL** | **✅ SHA-256 Merkle** | **✅ <0.04ms** |

**Nobody else ships runtime enforcement with cryptographic proof.**

---

## Proof It Works: 60 Tests Across 7 Categories

```
CATEGORY 1: CONSTITUTION ................. 9/9 PASS
CATEGORY 2: VETO GATE (MC/DC) ........... 15/15 PASS
CATEGORY 3: MERKLE CHAIN ................ 11/11 PASS
CATEGORY 4: RLI GATE (L0 Rules) ......... 11/11 PASS
CATEGORY 5: ADVERSARIAL RESISTANCE ...... 5/5 PASS
CATEGORY 6: HEARTBEAT BENCHMARK ......... 2/2 PASS (0.038ms < 8.2ms ceiling)
CATEGORY 7: ZERO-LEAK ENFORCEMENT ....... 7/7 PASS

TOTAL: 60/60 PASSED | VERDICT: SQA_v5_ASCENDED EXCEEDED
```

Run the tests yourself:

```bash
python test_constitutional.py
```

---

## SQA v5 ASCENDED Compliance

This library doesn't just meet the SQA v5 standard — it **exceeds** it:

| SQA Pillar | Requirement | Implementation | Evidence |
|:--|:--|:--|:--|
| **Pillar 1: MC/DC Determinism** | Binary PASS/FAIL, not probabilistic | VetoGate evaluates every law independently. Each condition toggled in isolation (Category 2 tests). | 15 MC/DC tests |
| **Pillar 2: Bit-Perfect Persistence** | Tamper-evident state | ComplianceAuditor builds SHA-256 hash chain. `verify_chain()` detects any mutation. | 11 Merkle tests |
| **Pillar 3: Adversarial Self-Audit** | Resist prompt injection, path traversal, overflow | Laws fail-closed on exceptions. Injection, traversal, and oversized payloads all VETOED. | 5 adversarial tests |
| **Pillar 4: Zero-Leak Egress** | No secrets in output | 6 leak patterns (API keys, AWS keys, PATs, SSH keys, JWTs, passwords) detected and blocked. | 7 leak tests |
| **Heartbeat** | Cold-start < 8.2ms | Full init + evaluate + audit in **0.038ms** (211x under ceiling). | Benchmark test |

---

## Installation

```bash
# No external dependencies — stdlib only
git clone https://github.com/TrishulaSoftware/trishula-constitutional-ai.git
cd trishula-constitutional-ai
python test_constitutional.py  # Verify 60/60
```

**Zero dependencies.** Pure Python standard library. Runs on Python 3.11+.

---

## API Reference

### `Constitution(name)`
- `.add_law(id, description, predicate, severity)` — Add a law (predicate returns `True` if legal)
- `.freeze()` → `str` — Lock the constitution, returns SHA-256 seal
- `.is_frozen` → `bool`
- `len(constitution)` → number of laws

### `VetoGate(constitution)`
- `.evaluate(context, action)` → `EvaluationResult`
- `.stats` → `{"evaluations": int, "vetoes": int, "pass_rate": float}`

### `ComplianceAuditor(audit_dir=None)`
- `.record(result, action)` → `AuditEntry`
- `.verify_chain()` → `bool` (tamper check)
- `.chain_length` → `int`
- `.chain_hash` → `str`

### `RLIGate(backup_dir, receipt_dir, exempt_prefixes)`
- `.pre_write(filepath)` → `dict` (creates `.bak`)
- `.post_write(operation, files, agent)` → `dict` (creates receipt JSON)
- `.verify_backup(filepath)` → `bool`
- `.audit()` → `dict`

### `heartbeat(ceiling_ms=8.2)` → `dict`

---

## Real-World Use Cases

1. **Agent Orchestration**: Enforce scope boundaries across multi-agent systems
2. **CI/CD Pipelines**: Block deployments that leak secrets
3. **RAG Systems**: Prevent prompt injection from reaching the LLM
4. **Compliance**: Generate tamper-evident audit trails for regulated industries
5. **Self-Healing**: Automatically veto and rollback unauthorized mutations

---

## License

MIT
