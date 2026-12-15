# Compliance Mapping, Lineage Levels & Technical Limitations

This document establishes precise regulatory terminology, detection categories, lineage maturity levels, and scope boundaries to avoid overstating legal or technical guarantees.

---

## 1. Sanitization & Pseudonymization vs. Anonymization

Following [AEPD guidance on pseudonymized data](https://www.aepd.es/preguntas-frecuentes/0-conceptos-basicos/FAQ-0006-sobre-los-datos-seudonimizados) and GDPR Article 4(5):

- Replacing detected identifiers (e.g., replacing a Spanish DNI with `[DNI_1]` or an IBAN with `[IBAN_1]`) performs **document sanitization and pseudonymization**, **not** legally guaranteed anonymization.
- Surrounding narrative text, job titles, rare dates, or unparsed indirect identifiers may still allow re-identification of a natural person.
- Accordingly, the CLI, manifests, and reports consistently use terms such as *sanitization*, *pseudonymization*, *processed document*, `sanitize --output-dir`, and `sha256_sanitized` rather than claiming "guaranteed anonymized copies."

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
- Regulatory mappings in manifests and reports are presented as **contextual engineering references**, never as automated legal determinations.

---

## 3. Three Levels of AI Data Lineage

To be strictly transparent about what the tool proves at each stage of the roadmap, lineage is classified into three maturity levels:

| Level | What It Proves | Evidence Produced | Target Version |
| :--- | :--- | :--- | :---: |
| **1. Declared Lineage** | The operator declared which AI/RAG system a scanned/sanitized document batch is intended for. | JSON manifest linking `sha256_original`, `sha256_sanitized`, findings, disposition, and declared `target_ai_system`. | `v0.2.0` |
| **2. Verified Lineage** | Opt-in connectors checked which documents are actually present/indexed inside a source repository or vector store. | Diff between approved manifests and live indexed documents, flagging unauthorized or over-permissioned files. | `v2.0.0` |
| **3. Observed Traceability** | A runtime LLM/MCP proxy recorded which documents, chunks, or fields an AI model/agent actually accessed during live execution. | Append-only runtime audit trail of tool calls, retrieved document references, and blocked/masked PII leaks. | `v3.0.0` |

---

## 4. Target Manifest Schema *(Illustrative — `v0.2.0` Text Scope)*

> **Illustrative data notice:** The SHA-256 strings below are **fictitious placeholder 64-character hex values with no correspondence to real files** (this folder currently contains design documentation only). Once `tests/corpus/` fixtures exist in `v0.1.0`–`v0.2.0`, example manifests will be generated directly from synthetic fixtures and validated via an automated `veilrag verify` test.
>
> Notice also that `manifest_schema_version` is versioned independently from `engine_version`, and that file paths/metadata are kept separate from sensitive content findings (with planned path-redaction options for shareable reports). Rich formats such as `.pdf` enter in `v0.3.0`.

```json
{
  "manifest_schema_version": "1.0",
  "engine_version": "0.2.0",
  "audit_id": "aud_2026_synthetic_0001",
  "timestamp_utc": "2026-12-15T11:30:00Z",
  "lineage_level": "declared",
  "target_ai_system": "support-rag-v1",
  "path_redaction": "relative",
  "documents": [
    {
      "metadata": {
        "path": "contracts/synthetic_contract.txt",
        "detected_format": "text/plain",
        "size_bytes": 1842
      },
      "integrity": {
        "sha256_original": "0000000000000000000000000000000000000000000000000000000000000001",
        "sha256_sanitized": "0000000000000000000000000000000000000000000000000000000000000002"
      },
      "extraction_status": "ok",
      "risk_level": "critical",
      "disposition": "sanitized_for_rag",
      "findings": [
        {
          "category": "personal_data",
          "type": "ES_DNI",
          "masked_value": "123****8Z",
          "validated": true,
          "severity": "high",
          "location": { "line": 14, "byte_offset": 412 },
          "regulatory_context": ["GDPR Art. 5", "GDPR Art. 32"]
        },
        {
          "category": "financial_employment",
          "type": "ES_IBAN",
          "masked_value": "ES91 **** **** **** **** 1234",
          "validated": true,
          "severity": "critical",
          "location": { "line": 18, "byte_offset": 589 },
          "regulatory_context": ["GDPR Art. 32"]
        }
      ]
    },
    {
      "metadata": {
        "path": "exports/corrupt_encoding.csv",
        "detected_format": "unknown/binary",
        "size_bytes": 512
      },
      "integrity": {
        "sha256_original": "0000000000000000000000000000000000000000000000000000000000000003",
        "sha256_sanitized": null
      },
      "extraction_status": "unreadable_encoding",
      "risk_level": "unknown_coverage_gap",
      "disposition": "review_required",
      "findings": []
    }
  ]
}
```

---

## 5. Legal Disclaimer

**VeilRAG** provides technical scanning, sanitization, and verifiable engineering evidence to assist governance and security workflows. It does **not** provide legal advice, does not guarantee full regulatory compliance, and does not replace review by a qualified legal counsel or Data Protection Officer (DPO).
