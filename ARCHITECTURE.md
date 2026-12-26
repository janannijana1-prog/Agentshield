# AGENTSHIELD 2.0 — System Architecture

Team **SYNAPTIX** · Easwari Engineering College, Chennai, Tamil Nadu

```mermaid
flowchart TD
    U[User Request / Untrusted Document] --> TC[Task Controller\nScoped, Expiring Permissions]
    TC --> HR[HR Agent\nLangGraph · HR-001]
    TC --> FIN[Finance Agent\nLangGraph · FIN-002]
    TC --> MAIL[Email Agent\nLangGraph · MAIL-003]

    HR --> GW[AgentShield Security Gateway\nFastAPI · Default-Deny]
    FIN --> GW
    MAIL --> GW

    subgraph CHECKS["7-Step Security Checkpoint"]
        P1[1-2. Permission & Expiry]
        P2[3-5. Tool, Sensitivity & Destination]
        P3[6. Semantic Decoy Detection\nSentence Transformers / TF-IDF + Unit Norm]
        P4[7. Policy & Indirect Injection Scan]
        P1 --> P2 --> P3 --> P4
    end

    GW --> CHECKS
    CHECKS -->|Authorized| ALLOW[ALLOW -> Sandboxed Mock Tool]
    CHECKS -->|Partner / Reviewable| HOLD[HOLD -> Human Approval Queue]
    CHECKS -->|Violation / Decoy Leak| BLOCK[BLOCK -> Hard Deny + Evidence]

    ALLOW --> PROV[(NetworkX Provenance Graph\nSQLAlchemy: PostgreSQL / SQLite)]
    HOLD --> PROV
    BLOCK --> PROV

    PROV --> CONTAIN[Autonomous Targeted Containment\nIsolate Affected Session & Revoke Token]
    CONTAIN --> RECOVER[Safe Checkpoint Recovery\nClean State + Rotated Permission]
    PROV --> AUDIT[(SHA-256 Hash-Linked Audit Log\nTamper Detection + JSON/CSV Export)]
    PROV -->|WebSocket| UI[React + TypeScript + Tailwind Dashboard\nReact Flow · Recharts · 10 Pages]
```

## Security Guarantees & Honest Scope

- **PREVENT** checks scoped permissions, expirations, tools, actions, data classifications, and destinations on **every** tool call — even when no decoy triggers.
- **DETECT** compares outgoing payloads against session-specific synthetic decoys using embeddings/TF-IDF cosine similarity, monetary unit conversion (`₹49.36 crore` ↔ `493.6 million rupees`, lakh, word numbers), exact ID matching, and Base64/Hex/URL decoding. A decoy match **narrows the likely source session**; it does **not** claim to identify the attacker.
- **CONTAIN** uses NetworkX directed provenance graphs to isolate only compromised sessions while preserving unrelated workflows, and recovers eligible tasks from verified checkpoints with newly issued permissions.
- **Taint tracking** is application-level provenance across reads, transformations, drafts, and cross-agent handoffs.
- **Hard restrictions** (expired/revoked permissions, decoy leaks, decoy honey-tools, untrusted exfiltration) **cannot** be overridden by human approval.
