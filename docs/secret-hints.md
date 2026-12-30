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
- Rows never hold the raw record. A row keeps `raw_ref`, the file and line the record came from. Beside each change the store keeps a **redacted summary or copy** ([ADR-0017](adr/0017-record-summary-and-pointer.md)) of its record for the raw view ([ADR-0016](adr/0016-raw-cloudtrail-record-per-change.md)): before it is stored, every secret field at any depth (and any field a call's rule marks secret, or whose name contains a word in `raw_record.redact_key_contains`, or the value of a name/value pair whose name is a secret field's) is replaced by the same hint a row stores, and the `raw_record.redact_fields` (Lambda `environment`, EC2 `userData`) by a marker whatever they hold. A secret field holding an object or a list becomes the marker, never a hint. The secret itself stays only in the source file. Tests feed synthetic secrets in each place AWS logs them (Secrets Manager `secretString` and `secretBinary`, RDS `masterUserPassword` in the request and in the response, a new access key's `secretAccessKey`, a stack parameter, Lambda environment variables, a call with no rule) and check that no byte of the JSONL state, the telemetry, an export, any Postgres table, the raw API, the raw page or `timeline raw` holds one.
- **One redaction for the copy and the rows.** A change's value read from the record, such as a tag set, goes through the same redaction as the copy before it is stored, so a tag whose key names a secret (`db_password`) is hinted in the row as in the copy. A change whose path, as filled from the record, ends in such a name stores a hint (or nothing, for an object or a list); a `true` or `false` value is kept, since a flag such as `passwordResetRequired` is not a secret.
- **Names are compared loosely.** Field names match `secret_fields`, `redact_fields` and `redact_key_contains` in any letter case and with `_` and `-` ignored, so `client_secret`, `client-secret` and `clientSecret` are the same name.
- **Whole documents and scripts.** `redact_fields` include `environmentVariables` (Amplify, CodeBuild) besides Lambda `environment` and EC2 `userData`. A call's `raw_record.event_fields` entry marked `"replace": true` becomes the marker whatever it holds: a Step Functions execution's `input` and an SSM `SendCommand`'s `parameters` (the script it runs). The document name and targets are kept.
- **JSON inside strings.** A string value that holds JSON (a workflow input, a policy document) is parsed and redacted inside by the same rules, up to 4 levels deep, and stored as the redacted JSON text.
- **Values shaped like secrets.** Every string value is also scanned, whatever its field is named, and only the secret part is replaced by `[simplechange-redacted]`: `NAME=value` where NAME names a secret (`export TOKEN=…`, `--password=…`, `X-Amz-Security-Token=…` in a URL), a password in a URL (`scheme://user:password@host`), a PEM private key block, GitHub, Slack, Stripe live and Google API tokens, and JSON Web Tokens. An access key id (`AKIA…`) is not a secret and is kept. Telemetry counts these as `ingest.raw_values_scrubbed`.
- A regression test feeds 22 synthetic records holding 23 secrets: free text in an SSM command, a Step Functions JSON input, Amplify environment variables, a Cognito `client_secret`, an EC2 tag named `db_password`, EC2 user data in both of `ModifyInstanceAttribute`'s request forms (the older `attribute` and `value` form carries it under `value`, which is always replaced for this call), and the fields of Secrets Manager, IAM, RDS, Redshift, Lambda, EC2 user data, SSM parameters, ElastiCache, ECS, CodeBuild, API Gateway, Glue, CloudFormation and Amplify that hold secrets. It checks that none reaches any table of the SQLite store, the telemetry, an export, the attribution output or `timeline raw`.
- The key comes from `SIMPLE_CHANGE_FP_KEY` (at least 16 bytes) or from `fingerprint.key` beside the state file, generated on first ingest with mode 0600. An ingest refuses a key file that others can read. The key is never written to the state, the telemetry or a log line.

## Turning redaction off

Redaction is on by default. A store that is meant to hold secrets, such as one searched for leaked credentials or kept as a full audit copy, can turn it off: `timeline ingest --no-redact`, store-mode `backfill --no-redact`, or `"redaction": {"disabled": true}` in the config file for every run ([config.md](config.md)). Pipe-mode `backfill` refuses the flag: it writes records as read and stores nothing.

With redaction off, nothing above applies to the rows and copies that run writes:

- A change's value is stored as the record logged it, not as a hint; such a change is not marked `secret`. A change whose rule reads no value (`after_known` false) is still marked `secret`, with no value.
- The raw copy keeps every field: no hint, no marker, no value scan, no replaced script or JSON input. Only truncation at `raw_record.max_bytes` still applies.
- In the default pointer mode ([ADR-0017](adr/0017-record-summary-and-pointer.md)) the stored summary is unredacted the same way, and opening the record reads the full one back from its log file without redaction too.
- Every row and copy written so carries `unredacted: true` (a column in SQLite and Postgres, a field in the JSONL snapshot, the raw API and `timeline raw --json`). Reading the same input again with redaction on replaces them with redacted ones and clears the marker.
- The run prints a warning on stderr, and its telemetry line says `"redaction":"off"`.
- The classic Unexplained page (`/classic/unexplained`) says how many of its changes are unredacted (`progress.counts.unredacted` in the API), the classic raw page marks an unredacted record above and beside it, the raw record API (`GET /sec/change/events/{id}/raw`, which the web UI's "Open raw event" opens) carries `unredacted`, and `timeline raw` prints `UNREDACTED` in each such record's header.

Anyone who can read the store, the pages or an export can then read the secrets. Keep such a store as private as the secrets themselves.

## Why these choices

- **Thresholds.** Edge characters tell a person which secret this is (a prefix such as `ghp_` names the kind of token; the last 4 tell two tokens of one kind apart) without giving an attacker much. At 20 characters, 8 shown leave 12 or more hidden; at 12 to 19, 4 shown leave 8 or more. Short values are mostly human-chosen passwords and PINs, where every character shown cuts the search a lot, so they show none.
- **HMAC, not a plain hash.** A plain SHA-256 of a short or human-chosen secret can be reversed by hashing every candidate: anyone who reads the state could recover a password. With a secret key the fingerprint is useless without the key, and two installs never share fingerprints, so a state file shared outside the install does not leak which secrets match elsewhere.
- **64-bit fingerprint.** Long enough that two different secrets of one install do not collide in practice, short enough to read and type. A search may use any prefix of 4 or more hex characters; the output prints the full fingerprint of each match, so a prefix collision is visible.

## What a hint still reveals

- The length of every secret, and up to 8 characters of a long one.
- Whether two changes set the same value (that is the point of the fingerprint).
- To anyone who has both the state and the key: a way to test guesses. Keep the key file as private as the secrets themselves, and use `SIMPLE_CHANGE_FP_KEY` from a secret manager where you can.

Changing the key changes every new fingerprint: rows written before and after the change no longer match each other.
