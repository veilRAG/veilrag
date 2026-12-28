# Compliance Mapping, Lineage Levels & Technical Limitations

This document establishes precise regulatory terminology, detection categories, lineage maturity levels, and scope boundaries to avoid overstating legal or technical guarantees.

---

## 1. Sanitization & Pseudonymization vs. Anonymization

Following [AEPD guidance on pseudonymized data](https://www.aepd.es/preguntas-frecuentes/0-conceptos-basicos/FAQ-0006-sobre-los-datos-seudonimizados) and GDPR Article 4(5):

- Replacing detected identifiers (for example replacing a Spanish DNI with fixed-mask `[REDACTED]`, or with a per-document pseudonym such as `[REDACTED_00001]`) performs **document sanitization and pseudonymization**, **not** legally guaranteed anonymization.
- Surrounding narrative text, job titles, rare dates, or unparsed indirect identifiers may still allow re-identification of a natural person.
- Accordingly, the CLI, manifests, and reports consistently use terms such as *sanitization*, *pseudonymization*, *processed document*, `sanitize --output-dir`, and original/optional processed digests rather than claiming "guaranteed anonymized copies."

---

## 2. Detection Categories & Regulatory Context

Detectors are grouped into four distinct categories so confidential business/employment records are not conflated with GDPR Article 9 special categories:

| Category | Examples | Regulatory Context (Indicative) |
| :--- | :--- | :--- |
| **Personal Data** | Spanish DNI/NIE (mod-23), CIF/NIF, Spanish phone numbers, email addresses | GDPR Art. 5 (data minimization), Art. 32 (security of processing) |
| **Financial & Employment Data** | EU/ES IBAN (ISO 7064 mod-97), NUSS (mod-97), payment cards (Luhn), payroll/salary indicators | Confidential personal/financial data (GDPR Art. 32); payrolls may *contain* special categories (e.g., union dues or sick-leave codes) but are not automatically Art. 9 data |
| **GDPR Special Categories (Art. 9 heuristics)** | Health/medical terms, sick-leave diagnoses, union affiliation, genetic/biometric indicators | GDPR Art. 9 (prohibited processing unless an explicit legal exception applies) |
| **Technical Secrets** | API keys (OpenAI, Anthropic, AWS, Stripe, GitHub), JWTs, PEM private keys, connection strings + entropy | Security & credential exposure (GDPR Art. 32; EU AI Act Art. 15 robustness/cybersecurity where applicable) |

### Note on EU AI Act Applicability
- Detection of a personal identifier (such as a DNI) does **not** automatically trigger EU AI Act Article 10 obligations.
- Applicability of EU AI Act articles (e.g., Art. 10 data governance for high-risk systems, Art. 12 logging, Art. 15 robustness, Art. 50 transparency) depends on the **AI system's risk classification, role (provider vs. deployer), and intended purpose**.
- The table above is background engineering context only. v0.2.0 inventories, manifests and reports contain no per-artifact regulatory-context or legal-classification fields, and no mapping is an automated legal determination.

---

## 3. Three Levels of AI Data Lineage

To be strictly transparent about what the tool proves at each stage of the roadmap, lineage is classified into three maturity levels:

| Level | What It Proves | Evidence Produced | Target Version |
| :--- | :--- | :--- | :---: |
| **1. Declared Lineage** | The operator declared which AI/RAG system a scanned/sanitized document batch is intended for. | JSON inventory linking original and optional processed digests, findings, disposition, and declared target. | `v0.2.0` |
| **2. Verified Lineage** | Opt-in connectors checked which documents are actually present/indexed inside a source repository or vector store. | Diff between approved manifests and live indexed documents, flagging unauthorized or over-permissioned files. | `v2.0.0` |
| **3. Observed Traceability** | A runtime LLM/MCP proxy recorded which documents, chunks, or fields an AI model/agent actually accessed during live execution. | Append-only runtime audit trail of tool calls, retrieved document references, and blocked/masked PII leaks. | `v3.0.0` |

---

## 4. Illustrative v0.2.0 artifacts

A private processed inventory can record a copy that passed validation and still requires human review. Keep it private because relative paths, labels, byte ranges and digests can be sensitive. The inventory records that review requirement only; it does not verify or enforce that review or ingestion occurred. The [command contract](v0.2.0-contract.md#evidence-artifacts) defines the frozen T16.1 field order, nullability, portable path rules and caps; artifacts contain no per-finding regulatory-context fields. Production artifacts emit compact single-line JSON with no trailing newline and record the actual Cargo package version in `engine_version` (canonical `0.1.0` during development, `0.2.0` at release); the examples below are pretty-printed for readability, and T18.3 replaces illustrative digests with fingerprints generated from synthetic fixtures.

```json
{
  "manifest_schema_version": "1.0",
  "engine_version": "0.2.0",
  "artifact_kind": "processed_inventory",
  "coverage": "complete",
  "omitted_documents": 0,
  "target_ai_system": "support-rag-v1",
  "documents": [
    {
      "metadata": {
        "source_path": "synthetic/intake.txt",
        "processed_name": "00001.txt",
        "format": "txt",
        "size_bytes": 81
      },
      "integrity": {
        "sha256_original": "0000000000000000000000000000000000000000000000000000000000000001",
        "sha256_sanitized": "0000000000000000000000000000000000000000000000000000000000000002"
      },
      "status": "complete",
      "risk_level": "high",
      "disposition": "published",
      "reason": null,
      "advisory_review_required": true,
      "findings": [
        {"detector_id": "dni", "start": 3, "end": 12, "severity": "high"},
        {"detector_id": "context_health", "start": 14, "end": 23, "severity": "low"}
      ]
    }
  ]
}
```

The redacted export of equivalent results uses a distinct artifact kind and only aggregate evidence (`target_ai_system` and `documents` are omitted). It is ineligible for verification.

```json
{
  "manifest_schema_version": "1.0",
  "engine_version": "0.2.0",
  "artifact_kind": "redacted_report",
  "coverage": "complete",
  "omitted_documents": 0,
  "counts": {
    "formats": {"txt": 1},
    "statuses": {"complete": 1},
    "dispositions": {"published": 1},
    "advisory_review_required": 1,
    "detectors": {"context_health": 1, "dni": 1},
    "severities": {"high": 1, "low": 1}
  }
}
```

---

## 5. Legal Disclaimer

**VeilRAG** provides technical scanning, sanitization, and verifiable engineering evidence to assist governance and security workflows. It does **not** provide legal advice, does not guarantee full regulatory compliance, and does not replace review by a qualified legal counsel or Data Protection Officer (DPO).
