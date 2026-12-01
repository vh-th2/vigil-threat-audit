@'
# Vigil Threat Intelligence (`vigil-threat-audit`)

Crowdsourced mobile threat intelligence and anti-scam platform engineered to detect SMS phishing, malicious URLs, fraudulent job postings, and viral misinformation through real-time **Cognitive Friction**.

---

## Architecture Overview

| Component | Path | Stack & Role |
| :--- | :--- | :--- |
| **Mobile Client** | `vigil_mobile_sensor/` | Flutter (Dart) cross-platform sensor and user-facing Cognitive Friction alerts |
| **Ingestion API** | `Vigilant.ThreatIntelligence/Vigilant.IngestionApi/` | C# (.NET) telemetry ingestion endpoint validating submissions and enqueueing evidence |
| **Background Processor** | `Vigilant.ThreatIntelligence/Vigilant.BackgroundProcessor/` | Event-driven worker running `ScamAnalysisEngine` over queued telemetry |
| **Shared Contracts** | `Vigilant.ThreatIntelligence/Vigilant.Shared/` | Shared DTOs, domain models, and serialization contracts |
| **AI Audit Prototype** | `prototypes/vigil_demo.py` | Python social engineering tactic analyzer and Gemini model evaluation script |
| **Evaluation Dataset** | `Vigilant.ThreatIntelligence/dissertation-benchmark.csv` | Structured South African telecom social-engineering benchmark dataset |

### Telemetry & Analysis Flow

```text
[vigil_mobile_sensor (Flutter)]
        │  HTTPS POST (ThreatFeedItemDto)
        ▼
[Vigilant.IngestionApi (.NET)] ──► [Azure Storage Queue (stvigilanttelemetry)]
                                                │
                                                ▼
                                   [Vigilant.BackgroundProcessor]
                                     (ScamAnalysisEngine + LLM)
                                                │
                                                ▼
                                   [Azure Cosmos DB (cosmos-vigil-threatintel)]
