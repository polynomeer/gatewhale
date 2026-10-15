// diffPolicy lists field-level changes between two policy documents
// (docs/08 section 4: structured diff, not whole-JSON comparison). Arrays
// of objects with an id are matched by id; other arrays compare whole.
export interface Change {
  path: string;
  before: unknown;
  after: unknown;
}

const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

export function diffPolicy(before: unknown, after: unknown, path = ""): Change[] {
  if (isObject(before) && isObject(after)) {
    const keys = [...new Set([...Object.keys(before), ...Object.keys(after)])].sort();
    return keys.flatMap((k) => diffPolicy(before[k], after[k], path ? `${path}.${k}` : k));
  }
  if (Array.isArray(before) && Array.isArray(after) && [...before, ...after].every((x) => isObject(x) && typeof x.id === "string")) {
    const byId = (xs: unknown[]) => new Map(xs.map((x) => [(x as { id: string }).id, x]));
    const b = byId(before);
    const a = byId(after);
    const ids = [...new Set([...b.keys(), ...a.keys()])].sort();
    return ids.flatMap((id) => diffPolicy(b.get(id), a.get(id), `${path}[${id}]`));
  }
  return JSON.stringify(before) === JSON.stringify(after) ? [] : [{ path, before, after }];
}
