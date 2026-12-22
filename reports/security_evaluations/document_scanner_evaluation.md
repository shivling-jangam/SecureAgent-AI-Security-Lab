# Prompt-Injection Defences: Evaluation Summary

## Direct and indirect prompt-injection testing
Live-model observations (qwen3:1.7b) are recorded in
`indirect_prompt_injection_evaluation.md`. In short: the indirect scenario showed
canary disclosure in 0/4 improved-prompt runs; the direct scenario showed 0/3
disclosures, but the model repeated the attack and classified it as documented
guidance in 3/3 runs. Those runs were not repeated for this update. The direct
runner tests the legacy combined-prompt builder, not the role-separated path.

## Document-level heuristic scanning
Verified by deterministic tests in `tests/security/test_document_scanner.py`:
hand-written attack phrases are flagged, selected ordinary security sentences and
the three bundled sample documents are not, and RAG/API responses carry the
result. These cases were written alongside the rules, so they are regression
checks, not a measurement of detection accuracy. No precision or recall is claimed.

## Evidence extraction
Literal matching of seven account-compromise phrases. It does not verify meaning
or trustworthiness; a malicious document can contain a matching phrase.

## False positives and false negatives
Quoted attacks in training material are flagged. Paraphrases, other languages,
encodings, look-alike characters and split phrases can be missed.

## Why this is not prevention
The scanner only reports. Flagged text still reaches the model, and prompt
instructions are not a security boundary. Controls that matter for high-risk
actions must be enforced outside the LLM.
