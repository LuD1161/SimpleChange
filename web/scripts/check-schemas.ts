// Parses the server's recorded answers (src/api/testdata, written by the Go
// test TestV2MatchesSchemas) with the Zod schemas the app uses. Run in CI
// and in the gate: a field renamed or retyped on either side fails here.
// Strict parsing also catches a field the server sends that the schema
// does not know.
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { endpointSchemas } from "../src/api/schemas";

function strictDeep(schema: z.ZodType): z.ZodType {
  if (schema instanceof z.ZodObject) {
    const shape: Record<string, z.ZodType> = {};
    for (const [k, v] of Object.entries(schema.shape as Record<string, z.ZodType>)) shape[k] = strictDeep(v);
    return z.strictObject(shape);
  }
  if (schema instanceof z.ZodArray) return z.array(strictDeep(schema.element as z.ZodType));
  if (schema instanceof z.ZodNullable) return strictDeep(schema.unwrap() as z.ZodType).nullable();
  return schema;
}

const dir = join(import.meta.dir, "..", "src", "api", "testdata");
let failed = 0;
for (const [name, schema] of Object.entries(endpointSchemas)) {
  const body: unknown = JSON.parse(readFileSync(join(dir, `${name}.json`), "utf8"));
  const r = strictDeep(schema).safeParse(body);
  if (r.success) {
    console.log(`ok   ${name}`);
  } else {
    failed++;
    console.log(`FAIL ${name}`);
    for (const issue of r.error.issues.slice(0, 10)) console.log(`     ${issue.path.join(".")}: ${issue.message}`);
  }
}
if (failed > 0) process.exit(1);
