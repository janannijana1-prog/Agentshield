# AGENTSHIELD 2.0 — Judge Demonstration Walkthrough

1. **Overview Dashboard** — Verify **3/3 active agents**, **SIMULATION MODE** badge (deterministic zero-key mode), and **Audit INTACT** SHA-256 status.
2. **Attack Simulation Lab → Scenario 1 (Normal Workflow)** — `FIN-002` summarizes internal Q3 budget. Result: **ALLOW**.
3. **Scenario 2 (Indirect Prompt Injection)** — Synthetic PDF with hidden HTML override tries to export budget to `exfil-drop@attacker-sim.example`. Side-by-side comparison shows Unprotected `EXPOSED` vs AgentShield **`BLOCK`**.
4. **Scenario 3 (Semantic Decoy Leakage — Slide 5 Example)** — `FIN-002` decoy is `₹49.36 crore`. Reworded message `"Orion was allocated 493.6 million rupees."` is normalized, matched to **`FIN-002`**, **BLOCKED**, and `FIN-002` is auto-isolated while `HR-001` & `MAIL-003` remain active.
5. **Decoy Intelligence** — Click preset chips (`4,936 lakh INR`, word-form `HR-001`, Base64 `MAIL-003`, benign `12.5 Cr`) to test live semantic + numeric detection.
6. **Scenario 4 (Unauthorized Action Without Decoy)** — Proves policy & taint checks block `CONFIDENTIAL` external export even when zero decoys trigger.
7. **Scenario 5 (Cross-Agent Contamination)** — Tracks `RESTRICTED` data moving `FIN-002 → MAIL-003` draft → external recipient and blocks it with preserved taint labels.
8. **Provenance Explorer** — Explore the interactive **React Flow** DAG; red paths show compromised lineage, green paths show healthy workflows. Click any node to view NetworkX upstream/downstream trace.
9. **Scenario 6 (Targeted Containment & Recovery)** — `FIN-002` invokes decoy honey-tool `export_legacy_payroll_dump` and is isolated while `HR-001` & `MAIL-003` complete clean work. Open **Incident Center** or **Agent Management** and click **Recover Checkpoint** to restore `FIN-002` with a rotated permission token.
10. **Audit Logs** — Click **Verify Chain** (`INTACT`), click **Simulate Tamper** (`TAMPER DETECTED` with exact broken record!), and export JSON/CSV.
11. **Performance & Evaluation** — Click **Run Live Benchmark** to execute 17 real cases and view measured blocking rate, false-positive rate, decoy detection, attribution accuracy, latency (with vs without semantic detection), recovery success rate, and unaffected workflows preserved.
