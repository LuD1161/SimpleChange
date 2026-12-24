# Secret hints: what the timeline keeps of a secret value

Status: accepted. Scope: how a row records the value of a secret field.

## Context

Some changes set a value that is itself a secret: a password, a token in an environment variable, a parameter value. The timeline must never hold such a value, because the state file, the telemetry and every output would then be a copy of the secret. Recording nothing at all is safe but leaves a responder with no way to tell two secrets apart, or to answer "this token leaked: where else was it set?"

AWS CloudTrail already leaves most secrets out of its records. It does not log the secret access key that `CreateAccessKey` returns, and it writes a placeholder (`HIDDEN_DUE_TO_SECURITY_REASONS`) in place of the password of a login profile. The values that can still appear are those whose content the caller chooses, such as Lambda environment variables, SSM parameter values or EC2 user data; whether a record carries them depends on the service and the call. The built-in AWS rule set records none of these yet. This note covers what happens when a rule does.

## Decision

A change whose value comes from a secret field (a field named in `secret_fields`, or a change marked `"secret": true`) stores a hint, never the value:

```json
{"secret": true, "len": 30, "hint": "ghp_…a1b2", "fp": "fp:1078a3c45e1f9b20"}
```

- `len` is the length in characters.
- `hint` shows edge characters only when the value is long enough that they reveal little. The thresholds are rule-set config (`secret_hint`), not code. The defaults: 20 characters or more shows the first 4 and the last 4; 12 to 19 shows the last 4; under 12 shows nothing. Loading refuses a policy that would show half a value or more.
- `fp` is a fingerprint: HMAC-SHA256 of the value under a per-install key, cut to 16 hex characters (64 bits). The same value gives the same fingerprint within one install, so `timeline find --fp` finds every change that set it.
- A value equal to a placeholder listed in `secret_hint.not_in_log_markers` is the source withholding the secret, not the secret: it is recorded as not in the log.
- A value a rule reads whole (an object, or a list of objects) that has a secret field anywhere inside it, such as an RDS response's `pendingModifiedValues.masterUserPassword`, is recorded as a secret that is not in the log, with no hint: a hint of the whole object's JSON could show the secret's first or last characters.
- Rows never hold the raw record. A row keeps `raw_ref`, the file and line the record came from. Beside each change the store keeps a **redacted copy** of its record for the raw view ([ADR-0016](adr/0016-raw-cloudtrail-record-per-change.md)): before it is stored, every secret field at any depth (and any field a call's rule marks secret, or whose name contains a word in `raw_record.redact_key_contains`, or the value of a name/value pair whose name is a secret field's) is replaced by the same hint a row stores, and the `raw_record.redact_fields` (Lambda `environment`, EC2 `userData`) by a marker whatever they hold. A secret field holding an object or a list becomes the marker, never a hint. The secret itself stays only in the source file. Tests feed synthetic secrets in each place AWS logs them (Secrets Manager `secretString` and `secretBinary`, RDS `masterUserPassword` in the request and in the response, a new access key's `secretAccessKey`, a stack parameter, Lambda environment variables, a call with no rule) and check that no byte of the JSONL state, the telemetry, an export, any Postgres table, the raw API, the raw page or `timeline raw` holds one.
- The key comes from `SIMPLE_CHANGE_FP_KEY` (at least 16 bytes) or from `fingerprint.key` beside the state file, generated on first ingest with mode 0600. An ingest refuses a key file that others can read. The key is never written to the state, the telemetry or a log line.

## Why these choices

- **Thresholds.** Edge characters tell a person which secret this is (a prefix such as `ghp_` names the kind of token; the last 4 tell two tokens of one kind apart) without giving an attacker much. At 20 characters, 8 shown leave 12 or more hidden; at 12 to 19, 4 shown leave 8 or more. Short values are mostly human-chosen passwords and PINs, where every character shown cuts the search a lot, so they show none.
- **HMAC, not a plain hash.** A plain SHA-256 of a short or human-chosen secret can be reversed by hashing every candidate: anyone who reads the state could recover a password. With a secret key the fingerprint is useless without the key, and two installs never share fingerprints, so a state file shared outside the install does not leak which secrets match elsewhere.
- **64-bit fingerprint.** Long enough that two different secrets of one install do not collide in practice, short enough to read and type. A search may use any prefix of 4 or more hex characters; the output prints the full fingerprint of each match, so a prefix collision is visible.

## What a hint still reveals

- The length of every secret, and up to 8 characters of a long one.
- Whether two changes set the same value (that is the point of the fingerprint).
- To anyone who has both the state and the key: a way to test guesses. Keep the key file as private as the secrets themselves, and use `SIMPLE_CHANGE_FP_KEY` from a secret manager where you can.

Changing the key changes every new fingerprint: rows written before and after the change no longer match each other.
