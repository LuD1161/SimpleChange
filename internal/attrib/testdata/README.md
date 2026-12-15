# Attribution test data

`context.jsonl` holds three synthetic CloudTrail records that the fixture set in `fixtures/cloudtrail` leaves out, because each fixture is one record and these are the calls that issued the credentials two fixtures use:

- the `AssumeRoleWithWebIdentity` that issued the CI session of `terraform_ci_role_write`;
- the two `AssumeRole` calls of the role chain behind `role_chaining_write` (an Identity Center session assumes `ops-entry-role`, which assumes `ops-deploy-role`).

They come unedited from the same SimpleEvents run the fixtures come from (release v0.3.1, seed 1, 3000 AWS events over 7 days ending 2026-11-01T00:00:00Z, 3 incidents per scenario; see `fixtures/README.md`). Accounts are `111111111111`, emails end in `@example.com`, keys and tokens contain `EXAMPLE`.
