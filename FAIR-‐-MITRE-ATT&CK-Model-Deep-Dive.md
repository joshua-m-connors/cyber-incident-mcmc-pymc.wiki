# Deep Dive: FAIR–MITRE ATT&CK Quantitative Risk Model Walkthrough
*(Technical Reference & Implementation Overview)*

---

## Introduction

This document provides a detailed, behind-the-scenes walkthrough of the **FAIR–MITRE ATT&CK Quantitative Risk Modeling Framework**, covering how each script functions, how data flows between them, and how analysts and developers can tune variables to explore alternate threat or control scenarios.

Unlike the main README, which focuses on *how to run* the model, this guide explains *how the model works* — diving into the computational and probabilistic logic underpinning the system.

By the end, readers will understand how the framework ties together:
- MITRE ATT&CK’s structured threat and control ontology
- FAIR’s loss-based risk modeling
- Bayesian inference (via PyMC)
- Stochastic simulation logic and adaptability modeling
- And finally, the architectural design behind the autonomous Agent container.

---

## System Overview

At a high level, the framework follows a four-phase pipeline:

1. **Data Extraction** – Building a baseline of mitigations and techniques from MITRE ATT&CK.
2. **Relevance Scoping** – Filtering the dataset to only include tactics and techniques associated with specific threat actors or campaigns.
3. **Control Strength Computation** – Aggregating mitigation-level data into tactic-level control strength distributions and generating visual dashboards.
4. **Quantitative Risk Modeling** – Using Bayesian inference and Monte Carlo simulation to model attacker progression, control effectiveness, and resulting financial losses.

These phases are implemented across four Python scripts:

| Script | Role |
|---------|------|
| `build_mitigation_influence_template.py` | Creates a baseline template of mitigations, coverage, and seed control strength ranges. |
| `build_technique_relevance_template.py` | Generates a matrix of relevant techniques by tactic, optionally filtered by ATT&CK campaigns or threat actors. |
| `mitre_control_strength_dashboard.py` | Aggregates mitigations into tactic-level weighted control strengths, applies gating logic, and produces a visual dashboard. |
| `cyber_incident_pymc.py` | Runs the Bayesian risk simulation, integrating FAIR-style loss modeling with MITRE-informed control distributions. |

---

## 1. `build_mitigation_influence_template.py`

### Purpose
This script constructs the baseline CSV used across the rest of the system. It loads MITRE’s **Enterprise ATT&CK** JSON dataset (`enterprise-attack.json`), identifies all **course-of-action** objects (mitigations), and maps them to the **attack-patterns** (techniques) they mitigate.

Each mitigation is scored by:
- How many techniques it mitigates.
- How many tactics those techniques span.
- A **normalized weight** based on relative coverage.
- A randomized **default strength range** (Control_Min / Control_Max).

These metrics serve as the foundation for subsequent weighted strength calculations and Monte Carlo sampling.

### Flow Summary
1. Load MITRE dataset (STIX bundle).  
2. Extract mitigations (`course-of-action`), techniques (`attack-pattern`), and relationships (`mitigates`).  
3. Build mappings between mitigations and techniques.  
4. Compute influence metrics (techniques mitigated, tactics covered).  
5. Assign a random default strength range (e.g., 30–70%).  
6. Output results to `mitigation_influence_template.csv`.

### Key Variables
| Variable | Description | Typical Range |
|-----------|--------------|----------------|
| `default_ranges` | Seed strength ranges for mitigations (in percent). | [(30,70), (35,65), (40,60)] |
| `random.seed(42)` | Controls deterministic randomization. | Any integer |
| `Weight` | Computed influence of each mitigation, normalized to 0–1. | Auto-calculated |

### Tunable Elements
Analysts can manually edit `Control_Min` and `Control_Max` to align with internal maturity assessments before running subsequent steps.

---

## 2. `build_technique_relevance_template.py`

### Purpose
Generates `technique_relevance.csv`, which allows users to **scope** the risk model to specific threat actors, malware families, or campaigns.

This ensures the simulation only models **tactics and mitigations** that are relevant to the entity being analyzed (e.g., APT29, FIN7, or campaign C0017).

### Flow Summary
1. Load the MITRE ATT&CK Enterprise JSON.  
2. Enumerate all **attack-patterns** and their associated tactics.  
3. Optionally pull techniques from:
   - One or more **procedures** (`--procedure "APT29"`).
   - One or more **campaigns** (`--campaign C0017`).
4. Output:
   - A CSV checklist with columns: *Tactic, Technique ID, Technique, Relevant*.
   - A JSON evidence file documenting what was auto-marked.

### Key Variables
| Variable | Description |
|-----------|-------------|
| `--procedure` | Name of a threat actor or malware/tool to auto-mark techniques for. |
| `--campaign` | MITRE campaign ID (e.g., C0017). |
| `--mark-all` | Mark all techniques as relevant (useful for organization-wide baselines). |
| `--dedupe-names` | Remove duplicate techniques under each tactic. |

### Tunable Elements
Editing the generated CSV lets analysts decide which techniques are in-scope (`Relevant = X`).  
This scoping directly influences which controls and tactics appear in the dashboard and risk simulation.

---

## 3. `mitre_control_strength_dashboard.py`

### Purpose
This script aggregates mitigation control strengths into **tactic-level** weighted averages, applies relevance filters, and generates an interactive **Plotly dashboard** that visualizes defensive posture across the MITRE ATT&CK kill chain.

### Flow Summary
1. Load ATT&CK dataset and mitigation relationships.  
2. Load the `mitigation_control_strengths.csv` file (or baseline template).  
3. If `technique_relevance.csv` is present, restrict to relevant techniques/tactics.  
4. Compute weighted mean/min/max control strengths per tactic.  
5. Apply *impact gating* logic:
   - “Encrypt Sensitive Information” → only if Exfiltration tactic is in-scope.
   - “Data Backup” → only if Impact tactics include backup techniques.
6. Save results:
   - Interactive dashboard (`mitre_tactic_strengths_*.html`)
   - Weighted summary CSV (`filtered_summary_*.csv`)

### Key Variables
| Variable | Description | Notes |
|-----------|--------------|-------|
| `DISCOUNT_CONTROLS` | List of generic mitigations (Audit, User Training, etc.) discounted by 50%. | Reduces overcounting of generic hygiene controls. |
| `MAX_HOVER_ITEMS` | Maximum mitigations shown in hover popups (default: 20). | Prevents visual overflow. |
| `USE_RELEVANCE_CSV` | Whether to automatically apply relevance filtering. | Default: True |
| `impact_reduction_controls` | Captures “Backup” and “Encryption” mitigation strengths for impact reduction modeling. | Passed downstream to risk model. |

### Tunable Elements
- Analysts can alter the **strength CSV** to reflect organizational posture.
- `discount_controls` can be modified to fine-tune control weighting.
- Adjusting `MAX_HOVER_ITEMS` controls dashboard interactivity.

---

## 4. `cyber_incident_pymc.py`

### Purpose
This is the **core simulation engine** that combines Bayesian inference with stochastic simulation. It uses the control strength outputs from the dashboard to simulate attack success and resulting financial loss distributions in a FAIR-consistent way.

### Flow Summary
1. **Load control strengths** from the dashboard summary or fallback SME map.  
2. **Build priors** for:
   - Attack frequency (λ) — lognormal prior.
   - Per-tactic success probabilities — Beta priors.  
3. **Sample posterior distributions** using PyMC (or fallback to numpy if PyMC unavailable).  
4. **Simulate attack attempts**:
   - Retry logic, fallback probabilities, detection rates, and adaptive learning.  
5. **Compute per-draw annualized losses**, applying stochastic impact reductions.  
6. **Generate summaries** (AAL, SLE, credible intervals).  
7. **Visualize results** — histograms, exceedance curves, and diagnostic dashboards.

---

### Core Variables & Tuning Parameters

| Variable | Purpose | Typical Range / Default |
|-----------|----------|--------------------------|
| **Frequency Priors** | | |
| `CI_MIN_FREQ`, `CI_MAX_FREQ` | 90% confidence interval for annual attempt rate (used to fit lognormal). | 4–24 |
| **Sampling Controls** | | |
| `N_SAMPLES`, `N_TUNE`, `N_CHAINS` | PyMC MCMC parameters controlling sample size, warmup, and chain count. | 4000 / 1000 / 4 |
| `TARGET_ACCEPT` | PyMC sampler acceptance target (stability vs speed). | 0.90 |
| **Threat & Adaptability** | | |
| `THREAT_CAPABILITY_RANGE` | Controls how capable adversaries are (higher = stronger). | (0.4, 0.95) |
| `ADAPTABILITY_RANGE` | Controls attacker learning speed between retries. | (0.3, 0.9) |
| `MAX_RETRIES_PER_STAGE` | Maximum retry attempts per tactic stage. | 3 |
| `FALLBACK_PROB` | Probability of returning to a prior stage after failure. | 0.25 |
| `DETECT_BASE`, `DETECT_INC_PER_RETRY` | Base detection probability and per-retry increment. | 0.01 / 0.03 |
| **Impact Reduction Controls** | | |
| `BACKUP_IMPACT_MULT`, `ENCRYPT_IMPACT_MULT` | Multipliers reducing losses when backup/encryption controls apply. | 0.60 / 0.50 |
| `STOCHASTIC_IMPACT_REDUCTION` | If True, sample random strength per draw; else use mean. | True |
| **Loss Modeling** | | |
| `loss_q5_q95` | FAIR-style per-category 5th/95th percentile bounds (USD). | See script defaults |
| `pareto_defaults` | Tail parameters for extreme Legal/Reputation losses. | α=2.75–3.5 |

---

### Key Simulation Mechanics

#### Attack Progression
- Attackers move through tactics sequentially.
- Each stage success probability is sampled from Beta(a,b) → derived from control strength ranges.
- Fallbacks and retries simulate detection and reattempts.

#### Threat Adaptability
- Adaptability follows a *logistic growth* curve:  
  \\( p' = p + a * (1 - p) * p \\)  
  where \( a \) is a random adaptability draw between `ADAPTABILITY_RANGE`.

#### Loss Composition
- For each successful chain:
  - Draws per-category losses from lognormal bodies (bounded at 99.9% quantile).
  - Adds Pareto tail events for rare, high-severity Legal/Reputation incidents.
- Impact controls scale down specific categories.

---

### Outputs
- CSVs summarizing raw results and AAL/SLE statistics.
- Dashboard PNGs: posterior distributions, ALE histograms, loss exceedance curves.
- Optional per-tactic parameter export via `--print-control-strengths`.

---

## 5. Integration Summary

The system operates in a clear, modular chain:

```
MITRE Dataset
    ↓
build_mitigation_influence_template.py
    ↓
mitigation_influence_template.csv
    ↓
build_technique_relevance_template.py
    ↓
technique_relevance.csv
    ↓
mitre_control_strength_dashboard.py
    ↓
filtered_summary_*.csv + HTML Dashboard
    ↓
cyber_incident_pymc.py
    ↓
Bayesian Monte Carlo Simulation → AAL / SLE / LEC
```

This design allows analysts to plug in new threat profiles or updated control data without modifying the underlying model logic.

---

## 6. Agent / Docker Enhancements

While the public model includes these four standalone scripts, an enhanced internal version was developed as an **autonomous FAIR–MITRE Agent** running inside a Docker container.

### Core Agent Capabilities
- **Automated daily actor assessments** pulling live threat data (e.g., CISA KEV, Mandiant, MITRE).  
- **Batch modeling of multiple actors**, each generating their own risk outputs.  
- **Dynamic file management**, with all results timestamped and organized by actor.  
- **Self-healing file logic**, ensuring outputs persist across container restarts.  
- **Automatic detection of ATT&CK dataset updates.**

### Containerization Enhancements
- Mapped `/app/output/` to host for persistence.  
- Set read-only safeguards on the app root to ensure clean run environments.  
- Configured automated execution via Docker Compose.  
- Implemented actor-specific naming and timestamping logic.

### Conceptual LLM Integration (Future Enhancement)
The next stage of development involves integrating a **Language Model (LLM)** layer to make the Agent self-tuning and context-aware.  
Planned functions include:
- **Adaptive Variable Tuning:** The LLM reviews past model outputs and tunes parameters such as TEF, capability, and adaptability ranges.  
- **Assumption Documentation:** Each run generates a structured narrative summarizing model rationale and parameter decisions.  
- **Human-in-the-loop Feedback:** Human reviewers approve or adjust LLM-suggested parameter updates, creating a feedback learning cycle.  
- **Threat Intelligence Parsing:** The LLM automatically extracts relevant ATT&CK techniques from narrative threat reports to seed the relevance CSV.

---

## Conclusion

This framework is not just a risk calculator — it’s a *simulation ecosystem* connecting threat intelligence, control analytics, and Bayesian reasoning under one unified architecture.

By combining MITRE ATT&CK structure with FAIR loss logic, it brings both technical fidelity and financial realism into cyber risk quantification.  
The modular design means that users can extend it — from simple CSV editing to full-fledged autonomous Agents or LLM-augmented decision systems.

---

© 2025 — FAIR–MITRE ATT&CK Quantitative Cyber Risk Framework  
Author: *Joshua M. Connors*  
License: *Open Use for Non-Commercial Research and Risk Analysis*

