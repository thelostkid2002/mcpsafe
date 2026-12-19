// Scoring for the real-world regression set: did we flag the CVE's sink before the fix, and stop after it?
import { covers, type Coverage, type InputKind } from '../classes.js';
import { LINE_TOLERANCE } from '../score.js';

export interface Expected {
  class: string;
  file: string;
  line: number;
  tool?: string;
  note?: string;
  /** What a scanner must read to find it; absent means source (docs/05). */
  input?: InputKind;
}

export interface FoundSink {
  cls: string;
  file: string;
  line: number;
  /** Reported as an intended capability (severity info, ADR-006). Still a detection: severity is not scored. */
  info?: boolean;
  /** Locations the reported flow passes through (source to sink), when the scanner reports one. */
  flow?: { file: string; line: number }[];
}

export interface RealWorldResult {
  /** Expected sinks flagged in the vulnerable commit. */
  detected: Expected[];
  /** Detected sinks whose every matching finding is informational (a user filtering out 'info' would miss them). */
  detectedOnlyAsInfo: Expected[];
  /** Detected only through a reported flow passing the labelled line (a sink inside a shared helper). */
  detectedViaFlow: Expected[];
  missed: Expected[];
  /** Missed sinks outside the scanner's declared coverage (class or input): not counted as misses (docs/05). */
  unsupported: Expected[];
  /** Expected sinks whose class is still reported in the same file after the fix. */
  stillFlaggedAfterFix: Expected[];
  /** Findings in the vulnerable commit that match no expected sink (triage these; not scored). */
  otherBefore: FoundSink[];
}

const near = (e: Expected, l: { file: string; line: number }) =>
  l.file === e.file && Math.abs(l.line - e.line) <= LINE_TOLERANCE;
const atSink = (e: Expected, f: FoundSink) => f.cls === e.class && near(e, f);
// A sink behind a project helper is labelled at the tool's call into the helper; a finding at the helper's own sink
// counts when its reported flow passes through that call (docs/05). The source location itself doesn't count.
const viaFlow = (e: Expected, f: FoundSink) =>
  f.cls === e.class && (f.flow ?? []).slice(1).some((l) => near(e, l));
const matches = (e: Expected, f: FoundSink) => atSink(e, f) || viaFlow(e, f);

export function scoreRealWorld(
  expected: Expected[],
  before: FoundSink[],
  after: FoundSink[],
  coverage?: Coverage,
): RealWorldResult {
  const detected = expected.filter((e) => before.some((f) => matches(e, f)));
  const supported = (e: Expected) => !coverage || covers(coverage, e.class, e.input ?? 'source');
  const notDetected = expected.filter((e) => !detected.includes(e));
  return {
    detected,
    detectedOnlyAsInfo: detected.filter((e) =>
      before.filter((f) => matches(e, f)).every((f) => f.info),
    ),
    detectedViaFlow: detected.filter((e) => !before.some((f) => atSink(e, f))),
    missed: notDetected.filter(supported),
    unsupported: notDetected.filter((e) => !supported(e)),
    // The fix may move lines, so after the fix any finding of the class in that file counts.
    stillFlaggedAfterFix: expected.filter((e) =>
      after.some((f) => f.cls === e.class && f.file === e.file),
    ),
    otherBefore: before.filter((f) => !expected.some((e) => matches(e, f))),
  };
}
