// URL state round trip: every view the resource list can show is written to
// the query string and read back unchanged, so a pasted link restores the
// exact view.
import { describe, expect, test } from "bun:test";
import type { ResourceListParams } from "@/api/queries";
import { applyPatch, readResourceListParams, readResourcePageState, writeResourceListParams } from "./url";

const views: ResourceListParams[] = [
  { type: [], account: [], who: [], console: false, unlisted: false, q: "", sort: "last", dir: "", page: 1 },
  {
    type: ["ec2_instance", "iam_role"],
    account: ["111111111111", "222222222222"],
    who: ["nobody", "person"],
    console: true,
    unlisted: false,
    q: "deploy role",
    sort: "changes",
    dir: "asc",
    page: 3,
  },
  { type: ["no_rule:example:widget"], account: [], who: ["repo"], console: false, unlisted: true, q: "a&b=c#d", sort: "name", dir: "desc", page: 12 },
];

describe("resource list URL state", () => {
  test.each(views.map((v) => [JSON.stringify(v), v] as const))("round trip %s", (_, v) => {
    const qs = writeResourceListParams(v).toString();
    expect(readResourceListParams(new URLSearchParams(qs))).toEqual(v);
  });

  test("defaults leave the URL empty", () => {
    const [first] = views;
    if (first) expect(writeResourceListParams(first).toString()).toBe("");
  });

  test("order of values does not matter", () => {
    const a = readResourceListParams(new URLSearchParams("type=b,a&who=person,nobody"));
    const b = readResourceListParams(new URLSearchParams("type=a,b&who=nobody,person"));
    expect(a).toEqual(b);
  });

  test("unknown values are dropped, not guessed", () => {
    const v = readResourceListParams(new URLSearchParams("who=alien,person&sort=size&dir=up&page=-2"));
    expect(v.who).toEqual(["person"]);
    expect(v.sort).toBe("last");
    expect(v.dir).toBe("");
    expect(v.page).toBe(1);
  });

  test("changing a filter resets the page; changing the page keeps the filters", () => {
    const start = new URLSearchParams("type=s3_bucket&page=4");
    expect(applyPatch(start, { who: ["nobody"] }).toString()).toBe("type=s3_bucket&who=nobody");
    expect(applyPatch(start, { page: 5 }).toString()).toBe("type=s3_bucket&page=5");
    expect(applyPatch(start, { type: [] }).toString()).toBe("");
  });
});

describe("resource page URL state", () => {
  test("graph node and timeline filter", () => {
    const p = new URLSearchParams("identity=arn%3Aaws%3Aiam%3A%3A111111111111%3Arole%2Fdeploy&node=identity%3Aarn");
    expect(readResourcePageState(p)).toEqual({ who: "", identity: "arn:aws:iam::111111111111:role/deploy", call: "", node: "identity:arn" });
  });
});
