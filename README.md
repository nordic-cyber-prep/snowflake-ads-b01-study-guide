# SnowPro Specialty: AI Governance & Security (ADS-B01) — 2027 Study Guide & Cheat Sheet

*Verified against Snowflake Docs: December 2026 · Independent MIT study notes by Nordic Cyber Compliance Press (not affiliated with, endorsed by, or sponsored by Snowflake Inc.; includes an author-disclosed Udemy link below).*

A principal-level architectural study guide, two exam-day trap tables, a **printable 1-page PDF cheat sheet** (`snowflake_ads_b01_cheat_sheet.pdf`), and three verified scenario questions mapped to the **Snowflake SnowPro Specialty: AI Governance & Security (ADS-B01)** domains.

- **Take the Free 10-Question Browser Diagnostic (No Login):** [Start ADS-B01 Readiness Check](https://exams.nordiccyberpress.workers.dev/snowflake-ads-b01-2027.html#quiz-root)
- **Full 360-Question Practice Suite (2×70Q Mocks + 4 Drills):** [Practice Exams: SnowPro AI Governance and Security ADS-B01 on Udemy](https://www.udemy.com/course/practice-exams-snowpro-ai-governance-and-security-ads-b01/?referralCode=A07A3E7A733EF733AC39) *(or open via the free diagnostic hub above to auto-apply any active direct instructor discount)*
- **Printable 1-Page Engineering Reference:** [Download `snowflake_ads_b01_cheat_sheet.pdf`](./snowflake_ads_b01_cheat_sheet.pdf)

[![SnowPro ADS-B01 1-Page Cheat Sheet Preview](./snowflake_ads_b01_cheat_sheet_preview.png)](./snowflake_ads_b01_cheat_sheet.pdf)

---

## 1. Five Official ADS-B01 Domains & Focus Areas

| Domain | Weight | High-Yield 2026-2027 Snowflake Focus |
| :--- | :---: | :--- |
| **Domain 1:** AI Security Foundations and Risk Assessment | **21%** | Shared responsibility, prompt injection/poisoning, Trust Center AI Security (`GRANT APPLICATION ROLE SNOWFLAKE.TRUST_CENTER_VIEWER`), PrivateLink, Tri-Secret Secure & CMK |
| **Domain 2:** AI Access Control and Identity | **23%** | **BCR-2378 (`2026_07`)** model RBAC (`CORTEX-MODEL-ROLE-*`), `USE AI FUNCTIONS`, Cortex Search Owner's Rights, Semantic View + base-table `SELECT`, Streamlit Restricted Caller's Rights (`RCR`) |
| **Domain 3:** AI Guardrails and Content Safety | **18%** | Cortex Guard (`AI_COMPLETE(..., model_parameters => {'guardrails': TRUE})`), `AI_REDACT` (`mode => 'detect'` vs. `'redact'`), `AI_FILTER`, `SYSTEM$CLASSIFY`, HITL approval gates |
| **Domain 4:** Governance, Data Protection, and Observability | **21%** | Horizon Catalog, Dynamic Masking / Row Access / Projection Policies, Differential Privacy (`DP_INTERVAL_LOW`/`HIGH`), `SNOWFLAKE.LOCAL.AI_OBSERVABILITY_EVENTS`, `CORTEX_AI_FUNCTIONS_USAGE_HISTORY` (`ROLE_NAMES[0]`) |
| **Domain 5:** Architecture, Data Governance, and Residency | **17%** | `CORTEX_ENABLED_CROSS_REGION` (`AWS_EU` London/Zurich boundary trap), SPCS External Access Integrations (EAI + Network Rules + Secrets), Apache Iceberg REST Catalog (IRC) Scan Plan API |

---

## 2. Core Architecture Decision Tables (Exam-Day Traps)

### A. Post-BCR-2378 (`2026_07`) Cortex RBAC & Execution Rights

| Workload / Requirement | Common Exam Trap | Verified 2026-2027 Snowflake Control |
| :--- | :--- | :--- |
| **Restrict LLMs & `AI_EMBED` to Vetted Models** | Setting `CORTEX_MODELS_ALLOWLIST` or granting `CORTEX-MODEL-ROLE-ALL` to engineering roles | With **BCR-2378 (`2026_07`)** enabled, allowlist is ignored; revoke `CORTEX-MODEL-ROLE-ALL` from `PUBLIC` and grant named `SNOWFLAKE."CORTEX-MODEL-ROLE-*"` roles |
| **SOC Triage in Trust Center AI Security Tab** | Running `GRANT DATABASE ROLE SNOWFLAKE.TRUST_CENTER_VIEWER` | Use **`GRANT APPLICATION ROLE`** `SNOWFLAKE.TRUST_CENTER_VIEWER` (reserve `TRUST_CENTER_ADMIN` for scanner schedules) |
| **Per-Tenant RAG Access in Cortex Search** | Assuming base-table masking or Row Access Policies auto-filter per caller | Cortex Search runs with **Owner's Rights** by design; enforce authenticated server-side filter predicates in search queries |
| **Per-Viewer Policies in Streamlit in Snowflake** | Relying on default Streamlit execution context | Enable container-runtime **Restricted Caller's Rights (RCR)** (`st.connection("snowflake-callers-rights")` + `GRANT CALLER SELECT`) |

### B. PII Guardrails, 2027 FinOps Views & Cross-Region Residency

| Scenario Pattern | Trap Option | Verified Control |
| :--- | :--- | :--- |
| **Extract Exact PII Start/End Offsets in Free Text** | `AI_REDACT(mode => 'redact')` or `SYSTEM$CLASSIFY` | Use **`AI_REDACT(input => col, mode => 'detect')`** (structured category + start/end offsets; best-effort) |
| **2027 Primary-Role AI Credit Chargeback** | `CORTEX_FUNCTIONS_USAGE_HISTORY` or `CORTEX_AISQL_USAGE_HISTORY` (deprecated Jan 15, 2027) | Query **`SNOWFLAKE.ACCOUNT_USAGE.CORTEX_AI_FUNCTIONS_USAGE_HISTORY`** and extract **`ROLE_NAMES[0]`** |
| **Frankfurt Account Barred from Non-EU Processing** | Setting `CORTEX_ENABLED_CROSS_REGION = 'AWS_EU'` | Keep **`'DISABLED'`** — `'AWS_EU'` maps `eu-west-2` (London) and `eu-central-2` (Zurich) alongside EU regions |

---

## 3. Sample Scenario Questions (From the 360-Question Practice Suite)

### Question 1 (Domain 1 — Trust Center AI Security Application Role)

**Scenario:** A platform team enables the Trust Center AI Security scanner package across production accounts running Cortex Agents and MCP servers. SOC analysts must triage posture alerts in the Snowsight AI Security tab while platform engineers retain exclusive ownership of scanner schedules and package toggles. Which SQL statement implements this separation of duties?

- **A.** `GRANT APPLICATION ROLE SNOWFLAKE.TRUST_CENTER_ADMIN TO ROLE SOC_ROLE`
- **B.** `GRANT APPLICATION ROLE SNOWFLAKE.TRUST_CENTER_VIEWER TO ROLE SOC_ROLE`
- **C.** `GRANT DATABASE ROLE SNOWFLAKE.TRUST_CENTER_VIEWER TO ROLE SOC_ROLE`
- **D.** `GRANT IMPORTED PRIVILEGES ON DATABASE SNOWFLAKE TO ROLE SOC_ROLE`

<details>
<summary>Show Verified Answer & Distractor Breakdown</summary>

**Correct Answer:** **B** (`GRANT APPLICATION ROLE SNOWFLAKE.TRUST_CENTER_VIEWER TO ROLE SOC_ROLE`)

- **Why B is right:** Trust Center roles are application roles in the `SNOWFLAKE` database; `GRANT APPLICATION ROLE SNOWFLAKE.TRUST_CENTER_VIEWER` grants Snowsight AI Security alert triage without scanner administration privileges.
- **Why A is wrong:** `TRUST_CENTER_ADMIN` permits enabling, disabling, and configuring scanner packages.
- **Why C is wrong:** `TRUST_CENTER_VIEWER` is an application role, not a database role, so `GRANT DATABASE ROLE` fails.
- **Why D is wrong:** `IMPORTED PRIVILEGES` on `SNOWFLAKE` over-exposes broad Account Usage metadata rather than scoping Snowsight Trust Center triage.

</details>

---

### Question 2 (Domain 2 — Post-BCR-2378 Cortex Model RBAC · Choose TWO)

**Scenario:** A Snowflake account running the `2026_07` behavior change bundle must restrict Cortex LLM and `AI_EMBED` invocations so only `AI_ENG_ROLE` can call security-vetted models, and newly released Snowflake models remain blocked until reviewed. Which **TWO** actions enforce this policy?

- **A.** Set `CORTEX_MODELS_ALLOWLIST` to approved model names at account level
- **B.** Revoke application role `CORTEX-MODEL-ROLE-ALL` from the `PUBLIC` role
- **C.** Grant application role `CORTEX-MODEL-ROLE-ALL` solely to `AI_ENG_ROLE`
- **D.** Grant specific `CORTEX-MODEL-ROLE-*` application roles to `AI_ENG_ROLE`
- **E.** Revoke `USAGE` privilege on all virtual warehouses from `PUBLIC` role

<details>
<summary>Show Verified Answer & Distractor Breakdown</summary>

**Correct Answers:** **B** and **D**

- **Why B & D are right:** Under **BCR-2378 (`2026_07`)**, `CORTEX_MODELS_ALLOWLIST` is ignored in authorization checks and `PUBLIC` holds `CORTEX-MODEL-ROLE-ALL` by default. Revoking `CORTEX-MODEL-ROLE-ALL` from `PUBLIC` and granting only vetted per-model `CORTEX-MODEL-ROLE-*` roles (alongside `USE AI FUNCTIONS`) locks access strictly to approved models.
- **Why A is wrong:** `CORTEX_MODELS_ALLOWLIST` is bypassed under `2026_07`.
- **Why C is wrong:** `CORTEX-MODEL-ROLE-ALL` automatically includes newly released unvetted models.
- **Why E is wrong:** Revoking warehouse `USAGE` breaks general SQL analytics without enforcing model-level RBAC.

</details>

---

### Question 3 (Domain 5 — `AWS_EU` Cross-Region Residency Trap)

**Scenario:** A regulated bank operates its Snowflake account in AWS Frankfurt (`eu-central-1`). Legal counsel strictly prohibits transient prompt or response processing outside European Union member states, while engineers request a Cortex model unavailable in Frankfurt. Which account parameter setting upholds the legal restriction?

- **A.** `ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'AWS_EU'`
- **B.** `ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'DISABLED'`
- **C.** `ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'AWS_GLOBAL'`
- **D.** `ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'ANY_REGION'`

<details>
<summary>Show Verified Answer & Distractor Breakdown</summary>

**Correct Answer:** **B** (`ALTER ACCOUNT SET CORTEX_ENABLED_CROSS_REGION = 'DISABLED'`)

- **Why B is right:** Snowflake's `'AWS_EU'` cross-region group includes `eu-west-2` (London) and `eu-central-2` (Zurich) alongside EU member-state regions. Keeping `'DISABLED'` guarantees transient inference never leaves Frankfurt (`eu-central-1`).
- **Why A is wrong:** `'AWS_EU'` permits routing to non-EU London and Zurich regions.
- **Why C & D are wrong:** `'AWS_GLOBAL'` and `'ANY_REGION'` permit routing outside Europe entirely.

</details>

---

## 4. Full 360-Question Practice Suite (6 Structured Exams)

- **Free Interactive Browser Diagnostic (No Sign-Up):** [Take the ADS-B01 Domain Readiness Check](https://exams.nordiccyberpress.workers.dev/snowflake-ads-b01-2027.html)
- **Full 360-Question Udemy Practice Suite (`2` Full-Weight 70Q Mocks + `4` Domain Deep Dives):** [Practice Exams: SnowPro AI Governance and Security ADS-B01 on Udemy](https://www.udemy.com/course/practice-exams-snowpro-ai-governance-and-security-ads-b01/?referralCode=A07A3E7A733EF733AC39) *(or open via the free diagnostic hub above to auto-apply any active direct instructor discount)*

---
*Published independently by Nordic Cyber Compliance Press. Independent educational resource; not affiliated with or endorsed by Snowflake Inc.*
