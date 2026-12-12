-- Run from the repository root with Lua or LuaJIT. Exercise the registered
-- postfilter with in-memory text parts and capture its payload before UCL.
local cfg = { enabled = true, skip_authenticated = false }
local check, sent

package.preload.rspamd_http = function()
  return { request = function(req) sent = req.body end }
end
package.preload.rspamd_util = function() return {} end
package.preload.rspamd_logger = function() return {} end
package.preload.ucl = function()
  return { to_format = function(payload) return payload end }
end

rspamd_config = {
  get_all_opt = function() return cfg end,
  register_symbol = function(_, symbol)
    if symbol.name == "MAMMOTH_CHECK" then
      check = symbol.callback
      return 1
    end
  end,
}
dofile("deploy/mailcow/rspamd-mammoth.lua")
assert(check)

local function empty() return nil end
local function part(text)
  return { get_content_oneline = function() return text end }
end
local function expect(limit, texts, expected)
  cfg.max_body_bytes = limit
  sent = nil
  local parts = {}
  for _, text in ipairs(texts) do
    parts[#parts + 1] = part(text)
  end
  check({
    get_header = empty,
    get_from = empty,
    get_queue_id = empty,
    get_message_id = empty,
    get_metric_result = empty,
    get_parts = empty,
    get_symbol = empty,
    has_symbol = empty,
    get_text_parts = function() return parts end,
    get_urls = function()
      return { { get_host = function() return "bücher.example" end } }
    end,
  })
  assert(sent and sent.body == expected)
  assert(#sent.body <= limit)
  assert(sent.url_domains[1] == "bücher.example")
end

expect(4, { "ab", "cd" }, "ab\nc")
expect(5, { "ab", "", "cd" }, "ab\ncd")
expect(3, { "ab", "cd" }, "ab")
expect(2, { "Aä" }, "A")
expect(3, { "Aäb" }, "Aä")
expect(4, { "a", "€" }, "a")
expect(5, { "a", "€" }, "a\n€")
expect(3, { "📬", "x" }, "")
expect(4, { "📬", "x" }, "📬")
expect(0, { "x" }, "")
