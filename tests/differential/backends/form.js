// Reads a JSON list of base64 form bodies on stdin and prints, for each, the
// name/value pairs URLSearchParams yields.
const chunks = [];
process.stdin.on("data", (c) => chunks.push(c));
process.stdin.on("end", () => {
  const out = JSON.parse(Buffer.concat(chunks).toString()).map((item) => {
    try {
      return [...new URLSearchParams(Buffer.from(item, "base64").toString("utf8"))];
    } catch (e) {
      return null;
    }
  });
  process.stdout.write(JSON.stringify(out));
});
