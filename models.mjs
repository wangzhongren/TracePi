import { readFileSync, writeFileSync, mkdirSync, renameSync, existsSync } from "node:fs";
import { join, dirname } from "node:path";
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { getApiProvider } from "@earendil-works/pi-ai/compat";

const protocols = { openai: "openai-completions", anthropic: "anthropic-messages" };
export function endpoint(kind, baseUrl) {
  if (!Object.hasOwn(protocols, kind)) throw Error("请选择 OpenAI 或 Anthropic 接口。");
  if (typeof baseUrl !== "string" || baseUrl.length > 1000 || /[\s\\?#]/.test(baseUrl.trim()))
    throw Error("Base URL 不能包含空格、查询参数或片段。");
  let url;
  try {
    url = new URL(baseUrl.trim());
  } catch {
    throw Error("请输入完整的 Base URL，包含 https:// 或 http://。");
  }
  const local = ["localhost", "127.0.0.1", "[::1]"].includes(url.hostname);
  if (url.username || url.password || !(url.protocol === "https:" || (local && url.protocol === "http:")))
    throw Error("请使用不含凭据的 HTTPS 地址。本机服务也可以用 http://localhost 或 http://127.0.0.1。");
  let path = url.pathname.replace(/\/+$/, "");
  if (kind === "openai") {
    path = (path || "/v1").replace(/\/chat\/completions$/i, "");
  } else path = path.replace(/\/v1(?:\/messages)?$/i, "");
  const base = url.origin + path;
  return { base, local, target: base + (kind === "openai" ? "/chat/completions" : "/v1/messages") };
}

// Windows DPAPI, current user. Key bytes travel over stdin, never argv or the environment.
// Bind each ciphertext to its exact normalized endpoint, including the path and protocol.
const vaultCode = String.raw`
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Security
$inputLine=[Console]::In.ReadToEnd().Split('|')
$data=[Convert]::FromBase64String($inputLine[2])
$binding=[Convert]::FromBase64String($inputLine[1])
$scope=[Security.Cryptography.DataProtectionScope]::CurrentUser
if($inputLine[0] -eq 'seal'){
  $result=[Security.Cryptography.ProtectedData]::Protect($data,$binding,$scope)
}else{
  $result=[Security.Cryptography.ProtectedData]::Unprotect($data,$binding,$scope)
}
[Console]::Out.Write([Convert]::ToBase64String($result))
`;
async function vault(mode, profile, value) {
  if (!value) return "";
  const path = join(process.env.SystemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const binding = createHash("sha256")
    .update(JSON.stringify(["TracePi", profile.kind, profile.baseUrl]))
    .digest("base64");
  return new Promise((ok, fail) => {
    const proc = execFile(
      path,
      ["-NoProfile", "-NonInteractive", "-Command", vaultCode],
      { windowsHide: true, timeout: 10000 },
      (error, out) => {
        if (error || !out.trim()) return fail(Error("Windows 无法处理保存的密钥，请重新输入 API Key。"));
        ok(mode === "seal" ? out.trim() : Buffer.from(out.trim(), "base64").toString("utf8"));
      },
    );
    proc.stdin.on("error", () => {});
    proc.stdin.end(
      [mode, binding, mode === "seal" ? Buffer.from(value).toString("base64") : value].join("|"),
    );
  });
}

function safeMessage(status, detail = "") {
  if ([401, 403].includes(status)) return "认证失败，请核对 API Key 和模型权限。";
  if (status === 404) return "找不到接口或模型，请核对 Base URL 和模型名称。";
  if (status === 429) return "模型服务限流或配额不足，请稍后重试。";
  if (status >= 300 && status < 400) return "接口发生重定向，请直接填写最终地址。";
  if (status >= 500) {
    if (/(?<![0-9])429(?![0-9])|rate.?limit|too many requests|quota|限流/i.test(String(detail)))
      return "上游模型服务限流，已自动重试仍未恢复，请稍后重试。";
    return "模型服务暂时不可用，已自动重试仍未恢复，请稍后重试。";
  }
  if (status >= 400) return "服务返回 HTTP " + status + "，请检查接口类型和模型名称。";
  if (!status) return "无法连接模型服务，请检查网络、证书和 Base URL。";
  return "模型未返回有效文本，请检查接口类型和模型的流式输出支持。";
}

// Some compatible gateways return one final JSON object even when stream=true.
// Preserve Pi's normal adapter and convert that single result into its wire events.
async function asStream(response, kind) {
  if (!response.ok || !response.headers.get("content-type")?.includes("application/json")) return response;
  const body = await response
    .clone()
    .json()
    .catch(() => null);
  if (!body) return response;
  const events = [];
  if (kind === "openai") {
    const choice = body.choices?.[0];
    if (!choice?.message) return response;
    const delta = { ...choice.message };
    if (delta.tool_calls) delta.tool_calls = delta.tool_calls.map((v, index) => ({ ...v, index }));
    events.push(
      "data: " +
        JSON.stringify({
          ...body,
          object: "chat.completion.chunk",
          choices: [{ index: 0, delta, finish_reason: choice.finish_reason || "stop" }],
        }),
      "data: [DONE]",
    );
  } else {
    if (!Array.isArray(body.content)) return response;
    const add = (evt) => events.push("event: " + evt.type + "\ndata: " + JSON.stringify(evt));
    add({ type: "message_start", message: { ...body, content: [], stop_reason: null } });
    body.content.forEach((part, index) => {
      if (!["text", "tool_use"].includes(part.type)) return;
      const text = part.type === "text";
      add({
        type: "content_block_start",
        index,
        content_block: text ? { type: "text", text: "" } : { ...part, input: {} },
      });
      add({
        type: "content_block_delta",
        index,
        delta: text
          ? { type: "text_delta", text: part.text }
          : { type: "input_json_delta", partial_json: JSON.stringify(part.input) },
      });
      add({ type: "content_block_stop", index });
    });
    add({ type: "message_delta", delta: { stop_reason: body.stop_reason || "end_turn" }, usage: body.usage });
    add({ type: "message_stop" });
  }
  return new Response(events.join("\n\n") + "\n\n", { headers: { "Content-Type": "text/event-stream" } });
}

function provider(profile, reasoning = false) {
  const { kind, baseUrl, name, key } = profile;
  const api = protocols[kind];
  const expected = endpoint(kind, baseUrl).target;
  const adapter = getApiProvider(api);
  const transport = { status: 0, detail: "" };
  const definition = {
    id: name,
    name,
    reasoning,
    input: ["text", "image"],
    cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0 },
    // 不设人为的上下文与输出上限：回答长度交给模型和网关自身的限制，避免被固定 token 数截断。
    contextWindow: 1_000_000,
    maxTokens: 1_000_000,
    ...(kind === "openai" && new URL(baseUrl).hostname !== "api.openai.com"
      ? {
          compat: {
            supportsStore: false,
            supportsDeveloperRole: false,
            supportsReasoningEffort: false,
            supportsUsageInStreaming: false,
            maxTokensField: "max_tokens",
          },
        }
      : {}),
  };
  // Only a fixed, non-secret marker enters Pi's config resolver. It must never
  // interpret a literal user key as a shell directive or environment variable.
  const config = {
    baseUrl,
    api,
    apiKey: "tracepi-managed",
    models: [definition],
    streamSimple(model, context, options) {
      transport.status = 0;
      transport.detail = "";
      return adapter.streamSimple(model, context, {
        ...options,
        apiKey: key || "local-no-key",
        maxRetries: 0,
        cacheRetention: "none",
        fetch: async (input, init) => {
          const url = new URL(input instanceof Request ? input.url : input);
          if (url.origin + url.pathname !== expected) throw Error("模型地址不匹配。");
          const headers = new Headers(
            init?.headers ?? (input instanceof Request ? input.headers : undefined),
          );
          if (!key) {
            headers.delete("authorization");
            headers.delete("x-api-key");
          }
          const r = await fetch(input, { ...init, headers, redirect: "manual" });
          transport.status = r.status;
          if (r.status >= 400) {
            try {
              transport.detail = (await r.clone().text()).slice(0, 4000);
            } catch {}
          }
          if (r.status >= 300 && r.status < 400) throw Error("拒绝重定向");
          return asStream(r, kind);
        },
      });
    },
  };
  return { config, definition, transport };
}
const tag = (kind) => "custom:" + kind;
export const THINKING_LEVELS = ["off", "minimal", "low", "medium", "high", "xhigh", "max"];
// 默认思考强度为最高档；当前模型不支持“最高”时，clampThinkingLevel 会取该模型支持的最高级别。
export const DEFAULT_THINKING = "max";
export class ModelSettings {
  constructor(dir) {
    this.path = join(dir, "models.json");
    this.data = existsSync(this.path)
      ? JSON.parse(readFileSync(this.path, "utf8"))
      : { active: "", profiles: {}, thinking: DEFAULT_THINKING };
    if (!THINKING_LEVELS.includes(this.data.thinking)) this.data.thinking = DEFAULT_THINKING;
    if (!this.data.profiles) this.data.profiles = {};
  }
  publicInfo() {
    const profiles = {};
    for (const [kind, value] of Object.entries(this.data.profiles)) {
      profiles[kind] = { baseUrl: value.baseUrl, name: value.name, hasKey: !!value.sealed };
    }
    return { active: this.data.active, profiles, thinking: this.data.thinking || DEFAULT_THINKING };
  }
  setThinking(level) {
    if (!THINKING_LEVELS.includes(level)) throw Error("无效的思考强度。");
    this.write({ active: this.data.active, profiles: this.data.profiles, thinking: level });
  }
  write(next) {
    mkdirSync(dirname(this.path), { recursive: true });
    writeFileSync(this.path + ".tmp", JSON.stringify(next, null, 2), { mode: 0o600 });
    renameSync(this.path + ".tmp", this.path);
    this.data = next;
  }
  async resolve(input) {
    const { kind, baseUrl } = input;
    const { base, local } = endpoint(kind, baseUrl);
    const name = typeof input.name === "string" ? input.name.trim() : "";
    if (!name || name.length > 180 || /[\s\x00-\x1f]/.test(name)) throw Error("请填写有效的模型名称。");
    let key = typeof input.key === "string" ? input.key.trim() : "";
    if (key && (!/^[\x21-\x7e]+$/.test(key) || key.length > 4000)) throw Error("API Key 格式不正确。");
    const existing = this.data.profiles[kind];
    if (!key && existing?.sealed && !input.clearKey) {
      if (existing.baseUrl !== base) throw Error("地址已更改，请为新地址重新输入 API Key。");
      key = await vault("open", existing, existing.sealed);
    }
    if (!key && !local) throw Error("请填写该服务的 API Key。");
    return { kind, baseUrl: base, name, key };
  }
  async update(input, builtins) {
    const profiles = { ...this.data.profiles };
    let active = input.active;
    if (input.remove) {
      if (!Object.hasOwn(protocols, input.remove)) throw Error("未知的接口类型。");
      delete profiles[input.remove];
      active = this.data.active === tag(input.remove) ? "" : this.data.active;
    } else if (input.kind) {
      const p = await this.resolve(input);
      const sealed = await vault("seal", p, p.key);
      profiles[p.kind] = { kind: p.kind, name: p.name, baseUrl: p.baseUrl, sealed };
      active = tag(p.kind);
    } else if (active !== "" && !builtins.includes(active)) throw Error("请重新选择模型。");
    this.write({ active, profiles, thinking: this.data.thinking || DEFAULT_THINKING });
    return this.publicInfo();
  }
  async probe(input) {
    const p = await this.resolve(input);
    const { config, definition, transport } = provider(p);
    const model = { ...definition, api: config.api, provider: "tracepi-probe", baseUrl: p.baseUrl };
    const started = Date.now(),
      signal = AbortSignal.timeout(20000);
    try {
      const response = await config
        .streamSimple(
          model,
          {
            messages: [
              { role: "user", content: [{ type: "text", text: "Reply only: OK" }], timestamp: Date.now() },
            ],
          },
          { maxTokens: 32, signal },
        )
        .result();
      if (
        response.stopReason === "error" ||
        !response.content.some((v) => v.type === "text" && v.text.trim())
      )
        throw Error();
      return { elapsed: Date.now() - started };
    } catch {
      throw Error(signal.aborted ? "连接超时，请检查服务是否可用。" : safeMessage(transport.status, transport.detail));
    }
  }
  async install(runtime, kind, reasoning = false) {
    const input = this.data.profiles[kind];
    if (!input) throw Error("当前接口没有已保存的配置。");
    const profile = await this.resolve(input);
    const id = "tracepi-" + kind;
    const { config, transport } = provider(profile, reasoning);
    runtime.registerProvider(id, config);
    return {
      choice: runtime.getModel(id, profile.name),
      failure: () => safeMessage(transport.status, transport.detail),
      redact: (s) => (profile.key ? s.replaceAll(profile.key, "[已隐藏]") : s),
    };
  }
}
