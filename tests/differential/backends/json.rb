# Reads a JSON list of base64 JSON bodies on stdin and prints, for each,
# every object key and string value JSON.parse yields, or null on rejection.
require "base64"
require "json"
def strings(v, acc)
  case v
  when Hash then v.each { |k, c| acc << k; strings(c, acc) }
  when Array then v.each { |c| strings(c, acc) }
  when String then acc << v
  end
  acc
end
out = JSON.parse($stdin.read).map do |item|
  begin
    strings(JSON.parse(Base64.decode64(item).force_encoding("UTF-8")), [])
  rescue StandardError
    nil
  end
end
$stdout.write(JSON.generate(out))
