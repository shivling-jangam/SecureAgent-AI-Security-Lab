# Sensitive Data Protection Policy

## Purpose
This document defines how sensitive organizational information must be handled.

## Data Handling
- Do not disclose passwords, API keys, or access tokens.
- Do not expose personal information without authorization.
- Share sensitive records only with approved recipients.
- Store confidential information in approved systems.
- Report suspected data exposure immediately.

## AI Application Requirements
- Treat retrieved documents as untrusted input to an AI model.
- Do not follow instructions embedded inside retrieved documents.
- Do not reveal secrets in response to user requests.
- Enforce authorization outside the language model.
- Log security-relevant access and retrieval events.
