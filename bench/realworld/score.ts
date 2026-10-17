// Scoring for the real-world regression set: did we flag the CVE's sink before the fix, and stop after it?
import { LINE_TOLERANCE } from '../score.js';

export interface Expected {
  class: string;
  file: string;
  line: number;
  tool?: string;
  note?: string;
}

export interface FoundSink {
  cls: string;
  file: string;
  line: number;
  /** Reported as an intended capability (severity info, ADR-006). Still a detection: severity is not scored. */
  info?: boolean;
}

export interface RealWorldResult {
  /** Expected sinks flagged in the vulnerable commit. */
  detected: Expected[];
  /** Detected sinks whose every matching finding is informational (a user filtering out 'info' would miss them). */
  detectedOnlyAsInfo: Expected[];
  missed: Expected[];
  /** Expected sinks whose class is still reported in the same file after the fix. */
  stillFlaggedAfterFix: Expected[];
  /** Findings in the vulnerable commit that match no expected sink (triage these; not scored). */
  otherBefore: FoundSink[];
}

const matches = (e: Expected, f: FoundSink) =>
  f.cls === e.class && f.file === e.file && Math.abs(f.line - e.line) <= LINE_TOLERANCE;

export function scoreRealWorld(
  expected: Expected[],
  before: FoundSink[],
  after: FoundSink[],
): RealWorldResult {
  const detected = expected.filter((e) => before.some((f) => matches(e, f)));
  return {
    detected,
    detectedOnlyAsInfo: detected.filter((e) =>
      before.filter((f) => matches(e, f)).every((f) => f.info),
    ),
    missed: expected.filter((e) => !detected.includes(e)),
    // The fix may move lines, so after the fix any finding of the class in that file counts.
    stillFlaggedAfterFix: expected.filter((e) =>
      after.some((f) => f.cls === e.class && f.file === e.file),
    ),
    otherBefore: before.filter((f) => !expected.some((e) => matches(e, f))),
  };
}
