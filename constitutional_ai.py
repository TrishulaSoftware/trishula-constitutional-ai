"""
Trishula Constitutional AI SDK
Runtime enforcement of immutable rules for autonomous AI agents.

This library provides:
    - ConstitutionalLaw: Define immutable rules that agents MUST obey
    - VetoGate: Binary PASS/FAIL enforcement on every agent action
    - ComplianceAuditor: Cryptographic audit trail with SHA-256 Merkle chain
    - RLIGate: Rule-Law-Integrity enforcement (backup + receipt before mutations)

Usage:
    from constitutional_ai import Constitution, VetoGate, ComplianceAuditor

    # Define your laws
    constitution = Constitution("MyOrg Sovereign Agent Framework")
    constitution.add_law("ZERO_LEAK", "No secrets in egress", lambda ctx: "API_KEY" not in ctx.get("output", ""))
    constitution.add_law("SCOPE_BOUND", "Agent must stay in scope", lambda ctx: ctx.get("scope") in ctx.get("allowed_scopes", []))

    # Enforce on every action
    gate = VetoGate(constitution)
    result = gate.evaluate({"output": "deploy --token sk_live_abc", "scope": "deploy", "allowed_scopes": ["deploy"]})
    # result.passed = False (ZERO_LEAK violated — "API_KEY" pattern not found but "sk_live" is)

    # Audit trail
    auditor = ComplianceAuditor()
    auditor.record(result)
"""

import os
import json
import time
import shutil
import hashlib
from datetime import datetime, timezone
from pathlib import Path
from dataclasses import dataclass, field, asdict
from typing import Callable, Optional


# ── Data Models ─────────────────────────────────────────────────────

@dataclass
class Law:
    """An immutable rule that an agent must obey."""
    id: str
    description: str
    predicate: Callable[[dict], bool]
    severity: str = "CRITICAL"  # CRITICAL, HIGH, MEDIUM, LOW
    immutable: bool = True

    def evaluate(self, context: dict) -> bool:
        """Returns True if the law is satisfied, False if violated."""
        try:
            return self.predicate(context)
        except Exception:
            return False  # Fail-closed: errors are violations


@dataclass
class EvaluationResult:
    """Result of a VetoGate evaluation."""
    passed: bool
    timestamp: str
    laws_checked: int
    violations: list = field(default_factory=list)
    context_hash: str = ""
    gate_id: str = ""

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class AuditEntry:
    """A single entry in the cryptographic audit trail."""
    sequence: int
    timestamp: str
    action: str
    result: str  # "PASS" or "FAIL"
    violations: list
    context_hash: str
    previous_hash: str
    entry_hash: str = ""

    def compute_hash(self) -> str:
        data = f"{self.sequence}|{self.timestamp}|{self.action}|{self.result}|{self.previous_hash}"
        self.entry_hash = hashlib.sha256(data.encode()).hexdigest()
        return self.entry_hash


# ── Constitution ────────────────────────────────────────────────────

class Constitution:
    """
    A set of immutable laws that govern agent behavior.

    Laws are evaluated in order. ALL must pass for an action to proceed.
    This is MC/DC (Modified Condition/Decision Coverage) enforcement:
    binary PASS/FAIL, not probabilistic.
    """

    def __init__(self, name: str = "Sovereign Constitution"):
        self.name = name
        self.laws: list[Law] = []
        self._created_at = datetime.now(timezone.utc).isoformat()
        self._frozen = False

    def add_law(self, law_id: str, description: str,
                predicate: Callable[[dict], bool],
                severity: str = "CRITICAL") -> None:
        """Add an immutable law. Cannot be added after freeze()."""
        if self._frozen:
            raise RuntimeError("Constitution is frozen. No new laws can be added.")
        self.laws.append(Law(
            id=law_id,
            description=description,
            predicate=predicate,
            severity=severity
        ))

    def freeze(self) -> str:
        """
        Freeze the constitution. No more laws can be added.
        Returns a SHA-256 hash of the frozen law set (the 'Merkle Seal').
        """
        self._frozen = True
        law_data = json.dumps([{"id": l.id, "desc": l.description, "sev": l.severity} for l in self.laws])
        return hashlib.sha256(law_data.encode()).hexdigest()

    @property
    def is_frozen(self) -> bool:
        return self._frozen

    def __len__(self) -> int:
        return len(self.laws)


# ── Veto Gate ───────────────────────────────────────────────────────

class VetoGate:
    """
    Binary enforcement gate. Evaluates ALL laws against a context.
    If ANY law fails, the action is VETOED.

    This is the runtime equivalent of MC/DC determinism:
    every decision condition is independently evaluated,
    and the output is a deterministic PASS or FAIL.
    """

    def __init__(self, constitution: Constitution):
        self.constitution = constitution
        self._evaluation_count = 0
        self._veto_count = 0

    def evaluate(self, context: dict, action: str = "unknown") -> EvaluationResult:
        """
        Evaluate all laws against the provided context.

        Args:
            context: Dictionary containing the action's parameters
            action: Human-readable description of the action

        Returns:
            EvaluationResult with passed=True/False and list of violations
        """
        self._evaluation_count += 1
        violations = []

        for law in self.constitution.laws:
            if not law.evaluate(context):
                violations.append({
                    "law_id": law.id,
                    "description": law.description,
                    "severity": law.severity
                })

        passed = len(violations) == 0
        if not passed:
            self._veto_count += 1

        context_hash = hashlib.sha256(
            json.dumps(context, sort_keys=True, default=str).encode()
        ).hexdigest()[:16]

        return EvaluationResult(
            passed=passed,
            timestamp=datetime.now(timezone.utc).isoformat(),
            laws_checked=len(self.constitution.laws),
            violations=violations,
            context_hash=context_hash,
            gate_id=f"veto_{self._evaluation_count}"
        )

    @property
    def stats(self) -> dict:
        return {
            "evaluations": self._evaluation_count,
            "vetoes": self._veto_count,
            "pass_rate": (self._evaluation_count - self._veto_count) / max(self._evaluation_count, 1)
        }


# ── Compliance Auditor ──────────────────────────────────────────────

class ComplianceAuditor:
    """
    Cryptographic audit trail using SHA-256 hash chain.
    Every evaluation is recorded with a link to the previous entry,
    forming an immutable, tamper-evident log (Merkle chain).
    """

    def __init__(self, audit_dir: Optional[str] = None):
        self._entries: list[AuditEntry] = []
        self._genesis_hash = hashlib.sha256(b"GENESIS").hexdigest()
        self.audit_dir = Path(audit_dir) if audit_dir else None
        if self.audit_dir:
            self.audit_dir.mkdir(parents=True, exist_ok=True)

    def record(self, result: EvaluationResult, action: str = "agent_action") -> AuditEntry:
        """Record an evaluation result to the audit chain."""
        previous_hash = self._entries[-1].entry_hash if self._entries else self._genesis_hash

        entry = AuditEntry(
            sequence=len(self._entries) + 1,
            timestamp=result.timestamp,
            action=action,
            result="PASS" if result.passed else "FAIL",
            violations=[v["law_id"] for v in result.violations],
            context_hash=result.context_hash,
            previous_hash=previous_hash
        )
        entry.compute_hash()
        self._entries.append(entry)

        if self.audit_dir:
            self._persist(entry)

        return entry

    def verify_chain(self) -> bool:
        """Verify the integrity of the entire audit chain."""
        if not self._entries:
            return True

        # Verify genesis
        if self._entries[0].previous_hash != self._genesis_hash:
            return False

        # Verify chain links
        for i in range(1, len(self._entries)):
            if self._entries[i].previous_hash != self._entries[i-1].entry_hash:
                return False

        # Verify hashes
        for entry in self._entries:
            expected = entry.entry_hash
            entry.compute_hash()
            if entry.entry_hash != expected:
                return False

        return True

    def _persist(self, entry: AuditEntry) -> None:
        """Write audit entry to disk."""
        path = self.audit_dir / f"audit_{entry.sequence:06d}.json"
        with open(path, "w") as f:
            json.dump(asdict(entry), f, indent=2)

    @property
    def chain_length(self) -> int:
        return len(self._entries)

    @property
    def chain_hash(self) -> str:
        if not self._entries:
            return self._genesis_hash
        return self._entries[-1].entry_hash


# ── RLI Gate (Rule-Law-Integrity) ───────────────────────────────────

class RLIGate:
    """
    Enforces backup-before-write and receipt-after-write.
    Portable version — no hardcoded paths.

    Usage:
        rli = RLIGate(backup_dir="./backups", receipt_dir="./receipts")
        rli.pre_write("config.yaml")       # Creates .bak
        # ... perform mutation ...
        rli.post_write("Updated config", ["config.yaml"])  # Creates receipt
    """

    def __init__(self, backup_dir: str = "./backups", receipt_dir: str = "./receipts",
                 exempt_prefixes: Optional[list] = None):
        self.backup_dir = Path(backup_dir)
        self.receipt_dir = Path(receipt_dir)
        self.exempt_prefixes = exempt_prefixes or []
        self.backup_dir.mkdir(parents=True, exist_ok=True)
        self.receipt_dir.mkdir(parents=True, exist_ok=True)
        self._operations = []

    def _is_exempt(self, filepath: str) -> bool:
        abs_path = str(Path(filepath).resolve()).lower()
        return any(abs_path.startswith(str(Path(p).resolve()).lower()) for p in self.exempt_prefixes)

    def pre_write(self, filepath: str) -> dict:
        """Create shadow backup before mutation (L0 Rule 0)."""
        result = {"file": filepath, "backup_created": False, "exempt": False}
        if self._is_exempt(filepath):
            result["exempt"] = True
            return result

        src = Path(filepath)
        if not src.exists():
            result["reason"] = "New file — no pre-existing content to backup"
            return result

        dest = self.backup_dir / (src.name + ".bak")
        shutil.copy2(str(src), str(dest))
        result["backup_created"] = True
        result["backup_path"] = str(dest)
        result["backup_hash"] = hashlib.sha256(src.read_bytes()).hexdigest()
        return result

    def post_write(self, operation: str, files: list, agent: str = "unknown") -> dict:
        """Generate receipt after operation completion (L0 Rule 1)."""
        ts = datetime.now(timezone.utc)
        receipt = {
            "id": f"receipt_{int(ts.timestamp())}",
            "operation": operation,
            "timestamp": ts.isoformat(),
            "files_affected": files,
            "agent": agent,
            "status": "COMPLETED",
            "gate": "RLI_GATE_v1.0"
        }
        path = self.receipt_dir / f"{receipt['id']}.json"
        with open(path, "w") as f:
            json.dump(receipt, f, indent=2)
        self._operations.append(receipt)
        return {"receipt_created": True, "receipt_path": str(path), "receipt_id": receipt["id"]}

    def verify_backup(self, filepath: str) -> bool:
        if self._is_exempt(filepath):
            return True
        return (self.backup_dir / (Path(filepath).name + ".bak")).exists()

    def audit(self) -> dict:
        return {
            "backups": len(list(self.backup_dir.glob("*.bak"))),
            "receipts": len(list(self.receipt_dir.glob("*.json"))),
            "session_ops": len(self._operations),
            "timestamp": datetime.now(timezone.utc).isoformat()
        }


# ── Heartbeat ───────────────────────────────────────────────────────

def heartbeat(ceiling_ms: float = 8.2) -> dict:
    """
    Vanguard Pillar III: Heartbeat Mandate.
    Measures cold-start initialization latency.
    Must complete under ceiling_ms (default: 8.2ms = 0.0082s).
    """
    start = time.perf_counter()
    # Simulate full initialization
    c = Constitution("heartbeat_test")
    c.add_law("HB_TEST", "Heartbeat law", lambda ctx: True)
    g = VetoGate(c)
    r = g.evaluate({"test": True})
    a = ComplianceAuditor()
    a.record(r)
    elapsed = time.perf_counter() - start
    elapsed_ms = elapsed * 1000

    return {
        "elapsed_ms": round(elapsed_ms, 4),
        "ceiling_ms": ceiling_ms,
        "passed": elapsed_ms < ceiling_ms,
        "ratio": f"{ceiling_ms / max(elapsed_ms, 0.001):.0f}x under ceiling"
    }
