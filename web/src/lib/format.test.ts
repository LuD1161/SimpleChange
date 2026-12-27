import { expect, test } from "bun:test";
import { durationWords, readSpanWords } from "./format";

test("durationWords picks the largest sensible unit", () => {
  expect(durationWords(45 * 60)).toBe("45 min");
  expect(durationWords(6 * 3600)).toBe("6 h");
  expect(durationWords(90 * 60)).toBe("1.5 h");
  expect(durationWords(3 * 86400)).toBe("3 days");
});

test("readSpanWords states the hours read, not a share of the window", () => {
  expect(readSpanWords("2026-12-16T17:00:00Z", "2026-12-16T23:00:00Z", 6 * 3600)).toBe("17:00–23:00 UTC on 16 Dec (6 h)");
  expect(readSpanWords("2026-12-15T22:00:00Z", "2026-12-16T04:00:00Z", 6 * 3600)).toBe("15 Dec 22:00 to 16 Dec 04:00 UTC (6 h)");
  expect(readSpanWords("2026-12-16T17:00:00Z", "2026-12-16T23:00:00Z", 5 * 3600)).toBe("17:00–23:00 UTC on 16 Dec (5 h read in that span)");
});
