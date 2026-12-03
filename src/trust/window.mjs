import { iso, minute } from '../contracts/value.mjs';

function errorAt(clock, elapsed) {
  return Math.ceil(elapsed * clock.driftPpm / 1_000_000);
}

export function bounds(clock, reference, instant) {
  const drift = errorAt(clock, Math.abs(instant - reference));
  return {
    low: instant + clock.offsetLowSeconds * 1000 - drift,
    high: instant + clock.offsetHighSeconds * 1000 + drift,
  };
}

function firstTrue(lower, upper, predicate) {
  let start = lower;
  let end = upper + 1;
  while (start < end) {
    const candidate = start + Math.floor((end - start) / 2);
    if (predicate(candidate)) end = candidate;
    else start = candidate + 1;
  }
  return start;
}

export function forecast(clock, capture, validity, profile) {
  const expires = capture + profile.maxEvidenceMinutes * minute;
  const uncertaintyLimit = profile.maxClockUncertaintySeconds * 1000;
  const before = validity.start;
  const after = validity.end;
  const earliest = firstTrue(capture, expires - 1, (time) => bounds(clock, capture, time).low >= before);
  const latest = firstTrue(capture, expires - 1, (time) => bounds(clock, capture, time).high >= after);
  const uncertainFrom = firstTrue(capture, expires - 1, (time) => {
    const { low, high } = bounds(clock, capture, time);
    return (high - low) > uncertaintyLimit;
  });
  const end = Math.min(latest, uncertainFrom, expires);
  const deadline = end === expires ? 'evidence_expiry' :
    end === latest ? 'certificate_expiry' : 'clock_uncertainty';
  return { start: earliest, end, expires, deadline, valid: earliest < end };
}

export function classifyTime(clock, capture, validity, profile, at) {
  if (at < capture) return { kind: 'not_observed' };
  if (at >= capture + profile.maxEvidenceMinutes * minute) return { kind: 'evidence_stale' };
  const { low, high } = bounds(clock, capture, at);
  const detail = { terminalEarliest: iso(low), terminalLatest: iso(high) };
  if (low >= validity.end) return { kind: 'expired', ...detail };
  if (high < validity.start) return { kind: 'not_yet_valid', ...detail };
  if (high - low > profile.maxClockUncertaintySeconds * 1000) {
    return { kind: 'clock_uncertain', reason: 'uncertainty_limit', ...detail };
  }
  if (low < validity.start || high >= validity.end) {
    return { kind: 'clock_uncertain', reason: 'validity_boundary', ...detail };
  }
  const window = forecast(clock, capture, validity, profile);
  const remainingMs = window.end - at;
  const minimum = profile.minimumRemainingMinutes * minute;
  return {
    kind: remainingMs < minimum ? 'maintenance_due' : 'safe',
    usableFrom: iso(window.start),
    usableUntil: iso(window.end),
    limitedBy: window.deadline,
    remainingMs,
    ...detail,
  };
}

export function changesInWindow(clock, capture, validity, profile) {
  const window = forecast(clock, capture, validity, profile);
  const until = window.expires - 1;
  const maxUncertainty = profile.maxClockUncertaintySeconds * 1000;
  const milestones = [
    capture, window.expires,
    firstTrue(capture, until, (time) => bounds(clock, capture, time).high >= validity.start),
    firstTrue(capture, until, (time) => bounds(clock, capture, time).low >= validity.start),
    firstTrue(capture, until, (time) => bounds(clock, capture, time).high >= validity.end),
    firstTrue(capture, until, (time) => bounds(clock, capture, time).low >= validity.end),
    firstTrue(capture, until, (time) => {
      const { low, high } = bounds(clock, capture, time);
      return high - low > maxUncertainty;
    }),
  ];
  if (window.valid && profile.minimumRemainingMinutes > 0) {
    milestones.push(Math.max(window.start, window.end - profile.minimumRemainingMinutes * minute + 1));
  }
  return milestones;
}
