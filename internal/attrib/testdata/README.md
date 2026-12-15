# Attribution test data

`context.jsonl` holds three synthetic CloudTrail records that the fixture set in `fixtures/cloudtrail` leaves out, because each fixture is one record and these are the calls that issued the credentials two fixtures use:

- the `AssumeRoleWithWebIdentity` that issued the CI session of `terraform_ci_role_write`;
- the two `AssumeRole` calls of the role chain behind `role_chaining_write` (an Identity Center session assumes `ops-entry-role`, which assumes `ops-deploy-role`).

They come unedited from the same SimpleEvents run the fixtures come from (the generator pin and run inputs are in `fixtures/README.md`; currently commit 8ddc056, seed 1, AWS only). Regenerate them with the fixtures: run the pinned generator's fixture plan, keep every record, and pick the STS calls whose response `credentials.accessKeyId` is the key of `terraform_ci_role_write` or of `role_chaining_write`, walking back through each caller's key. Accounts are `111111111111`, emails end in `@example.com`, keys and tokens contain `EXAMPLE`.
