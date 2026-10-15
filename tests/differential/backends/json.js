// Reads a JSON list of base64 JSON bodies on stdin and prints, for each,
// every object key and string value JSON.parse yields, or null on rejection.
const strings = (v, acc) => {
  if (Array.isArray(v)) v.forEach((c) => strings(c, acc));
  else if (v !== null && typeof v === "object") for (const [k, c] of Object.entries(v)) { acc.push(k); strings(c, acc); }
  else if (typeof v === "string") acc.push(v);
  return acc;
};
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c));
process.stdin.on("end", () => {
  const out = JSON.parse(Buffer.concat(chunks).toString()).map((item) => {
    try {
      return strings(JSON.parse(Buffer.from(item, "base64").toString("utf8")), []);
    } catch (e) {
      return null;
    }
  });
  process.stdout.write(JSON.stringify(out));
});
