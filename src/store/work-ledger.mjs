export function openReservations(journal, at) {
  const active = [];
  let cursor = 0;
  for (let entries; (entries = journal.events('maintenance', undefined, at, cursor, 250)).length;) {
    cursor = entries.at(-1).seq;
    for (const entry of entries) {
      if (entry.body.end <= at || journal.latest('maintenance-close', entry.subject, at)) continue;
      active.push(entry);
    }
  }
  return active;
}

export function canActivateAt(journal, effectiveAt, knownAt) {
  return openReservations(journal, knownAt).filter(({ body }) => body.end > effectiveAt)
    .map(({ subject, body }) => ({ id: subject, end: body.result.end }));
}
