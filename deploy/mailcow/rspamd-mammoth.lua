-- rspamd-mammoth.lua — Thin, update-safe Rspamd 4.x Lua postfilter for the
-- `rspamd-mammoth` Rust sidecar (System-1 multi-signal classification via mammoth-1).
--
-- Install in Rspamd / Mailcow:
--   1. Copy to `/etc/rspamd/plugins.d/mammoth.lua` (auto-loaded by Rspamd).
--   2. Copy `mammoth.conf` to `/etc/rspamd/local.d/mammoth.conf`.
--   3. Include it in `/etc/rspamd/rspamd.conf.local`:
--        mammoth { .include(try=true,priority=1,duplicate=merge) "$LOCAL_CONFDIR/local.d/mammoth.conf" }
--   4. Merge `groups-mammoth.conf` into `/etc/rspamd/local.d/groups.conf`.

local rspamd_http = require "rspamd_http"
local rspamd_logger = require "rspamd_logger"
local rspamd_util = require "rspamd_util"
local ucl = require "ucl"

local N = "mammoth"

local defaults = {
  enabled = false,
  url = "http://rspamd-mammoth:8080/v1/classify",
  timeout = 5.0,
  max_body_bytes = 24000,
  skip_authenticated = true,
  skip_already_rejected = true,
  skip_negative_ham = true,
  auth_token_file = nil,
  add_verdict_header = false,
}

local cfg = rspamd_config:get_all_opt(N)
if not cfg then
  return
end
for k, v in pairs(defaults) do
  if cfg[k] == nil then
    cfg[k] = v
  end
end
if not cfg.enabled then
  rspamd_logger.infox(rspamd_config, "%s: disabled in config", N)
  return
end

local auth_token = nil
if cfg.auth_token_file and cfg.auth_token_file ~= "" then
  local f = io.open(cfg.auth_token_file, "r")
  if f then
    auth_token = (f:read("*a") or ""):gsub("%s+$", "")
    f:close()
  else
    rspamd_logger.warnx(rspamd_config, "%s: could not read auth_token_file %s", N, cfg.auth_token_file)
  end
end

local function clean_dom(s)
  -- Preserve the whole Unicode name for IDNA conversion in the sidecar.
  return tostring(s or "")
end

local function is_watchdog_probe(task)
  local from_hdr = (task:get_header("From") or ""):lower()
  local to_hdr = (task:get_header("To") or ""):lower()
  local patterns = {
    "watchdog@localhost",
    "null@localhost",
    "monitoring-system@everycloudtech.us",
    "monitor@tools.mailflowmonitoring.com",
    "supertool@mxtoolbox.com",
    "test@mxtoolboxsmtpdiag.com",
    "open-relay-check@mailcow.email",
  }
  for _, p in ipairs(patterns) do
    if from_hdr:find(p, 1, true) or to_hdr:find(p, 1, true) then
      return true
    end
  end
  return false
end

local function pick_symbol(task, choices)
  for _, item in ipairs(choices) do
    if task:has_symbol(item[1]) then
      return item[2]
    end
  end
  return "unknown"
end

local function parse_addr_domain(header_val, task)
  local ok, addrs = pcall(rspamd_util.parse_mail_address, header_val, task:get_mempool())
  if ok and addrs and addrs[1] and addrs[1].domain then
    return clean_dom(addrs[1].domain)
  end
  return nil
end

local function extract_server_evidence(task)
  local ev = {
    spf = pick_symbol(task, {
      { "R_SPF_ALLOW", "pass" },
      { "R_SPF_FAIL", "fail" },
      { "R_SPF_SOFTFAIL", "softfail" },
      { "R_SPF_NA", "none" },
    }),
    dkim = pick_symbol(task, {
      { "R_DKIM_ALLOW", "pass" },
      { "R_DKIM_REJECT", "fail" },
      { "R_DKIM_NA", "unsigned" },
    }),
    dmarc = pick_symbol(task, {
      { "DMARC_POLICY_ALLOW", "pass" },
      { "DMARC_POLICY_REJECT", "fail" },
      { "DMARC_POLICY_QUARANTINE", "fail" },
      { "DMARC_POLICY_SOFTFAIL", "fail" },
      { "DMARC_NA", "no_policy" },
    }),
    dkim_domains = {},
    flags = {},
  }

  local mime_from = ((task:get_from("mime") or {})[1] or {}).domain
  local smtp_from = ((task:get_from("smtp") or {})[1] or {}).domain
  if mime_from then ev.from_domain = clean_dom(mime_from) end
  if smtp_from then ev.envelope_domain = clean_dom(smtp_from) end

  local rt = task:get_header("Reply-To")
  if rt then
    local parsed = parse_addr_domain(rt, task)
    if parsed then ev.reply_to_domain = parsed end
  end

  local dk = task:get_symbol("R_DKIM_ALLOW")
  if dk and dk[1] and dk[1].options then
    for _, o in ipairs(dk[1].options) do
      local d = clean_dom(o:match("^[^:]+"))
      if d ~= "" then
        ev.dkim_domains[#ev.dkim_domains + 1] = d
      end
    end
  end

  local interesting_flags = {
    "PHISHING",
    "FREEMAIL_FROM",
    "FREEMAIL_REPLYTO",
    "FORGED_SENDER",
    "HAS_LIST_UNSUB",
    "RDNS_NONE",
    "BAYES_SPAM",
    "BAYES_HAM",
  }
  for _, sym in ipairs(interesting_flags) do
    if task:has_symbol(sym) then
      ev.flags[#ev.flags + 1] = sym
    end
  end

  return ev
end

local function extract_body(task, max_bytes)
  local parts = task:get_text_parts()
  if not parts or #parts == 0 then
    return ""
  end
  local chunks = {}
  local total = 0
  for _, tp in ipairs(parts) do
    local content = tostring(tp:get_content_oneline() or tp:get_content() or "")
    if #content > 0 then
      local sep = #chunks > 0 and 1 or 0
      local remaining = max_bytes - total - sep
      if remaining <= 0 then
        break
      end
      if #content > remaining then
        -- Rspamd text parts are UTF-8. If the first omitted byte is a
        -- continuation, omit the rest of that code point as well.
        while remaining > 0 do
          local b = content:byte(remaining + 1)
          if b < 128 or b >= 192 then break end
          remaining = remaining - 1
        end
        if remaining > 0 then
          chunks[#chunks + 1] = content:sub(1, remaining)
        end
        break
      end
      chunks[#chunks + 1] = content
      total = total + sep + #content
    end
  end
  return table.concat(chunks, "\n")
end

local function extract_url_domains(task)
  local seen = {}
  local out = {}
  local urls = task:get_urls(false) or {}
  for _, u in ipairs(urls) do
    local host = clean_dom(u:get_host())
    local key = host:lower()
    if host ~= "" and not seen[key] then
      seen[key] = true
      out[#out + 1] = host
      if #out >= 30 then break end
    end
  end
  return out
end

local function extract_attachment_exts(task)
  local seen = {}
  local out = {}
  for _, p in ipairs(task:get_parts() or {}) do
    local fn = p:get_filename()
    if fn then
      local ext = fn:lower():match("%.([%w]+)$")
      if ext and not seen[ext] then
        seen[ext] = true
        out[#out + 1] = ext:sub(1, 12)
        if #out >= 20 then break end
      end
    end
  end
  return out
end

local function extract_existing_gpt_prob(task)
  for _, sym in ipairs({ "GPT_SPAM", "GPT_HAM" }) do
    local s = task:get_symbol(sym)
    if s and s[1] and s[1].options and s[1].options[1] then
      local p = tonumber(tostring(s[1].options[1]):match("([0-9]+%.?[0-9]*)"))
      if p then
        return p
      end
    end
  end
  return nil
end

local function mammoth_check(task)
  if is_watchdog_probe(task) then
    return
  end
  if cfg.skip_authenticated and task:get_user() then
    return
  end

  local metric = task:get_metric_result()
  local current_score = nil
  if metric then
    current_score = metric.score
    if metric.passthrough then
      return
    end
    -- Subtract GPT_SPAM weight when checking skip_already_rejected so Mammoth runs
    -- side-by-side on every gray-zone mail that GPT_CHECK evaluated.
    local gpt_sym = task:get_symbol("GPT_SPAM")
    local gpt_score = (gpt_sym and gpt_sym[1] and tonumber(gpt_sym[1].score)) or 0.0
    local pre_gpt_score = (metric.score or 0.0) - gpt_score
    local reject_threshold = (metric.thresholds and metric.thresholds.reject) or 15.0
    if cfg.skip_already_rejected and pre_gpt_score >= reject_threshold and (metric.npositive or 0) > 1 then
      return
    end
    if cfg.skip_negative_ham and metric.action == "no action" and pre_gpt_score < 0 then
      return
    end
  end

  local payload_obj = {
    queue_id = task:get_queue_id(),
    message_id = task:get_message_id(),
    from = task:get_header("From") or "",
    envelope_from = ((task:get_from("smtp") or {})[1] or {}).addr,
    reply_to = task:get_header("Reply-To"),
    subject = task:get_header("Subject") or "",
    body = extract_body(task, cfg.max_body_bytes),
    url_domains = extract_url_domains(task),
    attachment_extensions = extract_attachment_exts(task),
    server_evidence = extract_server_evidence(task),
    rspamd_score = current_score,
    existing_gpt_probability = extract_existing_gpt_prob(task),
  }

  local headers = { ["Content-Type"] = "application/json" }
  if auth_token and auth_token ~= "" then
    headers["Authorization"] = "Bearer " .. auth_token
  end

  rspamd_http.request({
    task = task,
    url = cfg.url,
    method = "post",
    headers = headers,
    body = ucl.to_format(payload_obj, "json-compact"),
    timeout = cfg.timeout,
    callback = function(err, code, body)
      if err or code ~= 200 or not body then
        rspamd_logger.warnx(task, "%s: sidecar call failed (code=%s, err=%s)", N, tostring(code), tostring(err))
        task:insert_result("MAMMOTH_ERROR", 0.0, tostring(code or err))
        return
      end

      local parser = ucl.parser()
      local ok, perr = parser:parse_string(body)
      if not ok then
        rspamd_logger.warnx(task, "%s: invalid JSON from sidecar: %s", N, tostring(perr))
        task:insert_result("MAMMOTH_ERROR", 0.0, "json_parse")
        return
      end

      local data = parser:get_object() or {}
      for _, sym in ipairs(data.symbols or {}) do
        if sym.name then
          local score = tonumber(sym.score) or 0.0
          local opt = tostring(sym.option or "")
          task:insert_result(sym.name, score, opt)
        end
      end

      if cfg.add_verdict_header and data.summary then
        task:set_milter_reply({
          add_headers = {
            ["X-Mammoth-Verdict"] = { value = tostring(data.summary), order = 0 },
          },
        })
      end
    end,
  })
end

local id = rspamd_config:register_symbol({
  name = "MAMMOTH_CHECK",
  type = "postfilter",
  priority = 6,
  callback = mammoth_check,
  score = 0.0,
  group = "mammoth",
})

local virtual_symbols = {
  "MAMMOTH_PHISHING",
  "MAMMOTH_SCAM_BEC",
  "MAMMOTH_SPAM_BULK",
  "MAMMOTH_PROMPT_INJ",
  "MAMMOTH_LEGIT_TX",
  "MAMMOTH_NEWSLETTER",
  "MAMMOTH_UNCERTAIN",
  "MAMMOTH_OBFUSCATION",
  "MAMMOTH_ERROR",
}

for _, sym in ipairs(virtual_symbols) do
  rspamd_config:register_symbol({
    name = sym,
    type = "virtual",
    parent = id,
    score = 1.0,
    one_shot = true,
    group = "mammoth",
  })
end
