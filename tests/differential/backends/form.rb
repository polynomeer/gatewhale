# Reads a JSON list of base64 form bodies on stdin and prints, for each, the
# name/value pairs URI.decode_www_form yields, or null when it rejects.
require "base64"
require "json"
require "uri"
out = JSON.parse($stdin.read).map do |item|
  begin
    URI.decode_www_form(Base64.decode64(item).force_encoding("UTF-8"))
  rescue StandardError
    nil
  end
end
$stdout.write(JSON.generate(out))
