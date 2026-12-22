import http.client
import json
import os
import re
import time
import urllib.error
import urllib.request

from .miniyaml import load_file

RETRY_STATUS = (408, 429, 500, 502, 503, 504, 529)
REPLY_TOOL = {
    "type": "function",
    "function": {
        "name": "reply",
        "description": "Send your reply: the single JSON object the instructions ask for.",
        "parameters": {
            "type": "object",
            "required": ["action"],
            "additionalProperties": True,
            "properties": {
                "action": {"type": "string", "enum": ["query", "verdict"]},
                "query": {"type": "string"},
                "start": {"type": "string"},
                "end": {"type": "string"},
                "verdict": {"type": "string", "enum": ["false_positive", "suspicious", "unknown"]},
                "confidence": {"type": "number"},
                "reason": {"type": "string"},
            },
        },
    },
}
SECRET_KEYS = ("api_key", "key", "token", "password", "secret")


class BackendError(RuntimeError):
    kind = "backend"
    seconds = 0
    tokens_out = 0


class Runaway(BackendError):
    kind = "runaway"

    def __init__(self, message, tokens_out=0):
        super().__init__(message)
        self.tokens_out = tokens_out or 0


def reply_objects(text):
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    decoder = json.JSONDecoder()
    position = text.find("{")
    while position >= 0:
        try:
            obj, length = decoder.raw_decode(text[position:])
        except ValueError:
            obj, length = None, 1
        if isinstance(obj, dict) and ("action" in obj or "verdict" in obj):
            yield obj
        position = text.find("{", position + length)


def parse_reply(text):
    found = list(reply_objects(text))
    if len({str(obj["verdict"]).strip().lower() for obj in found if "verdict" in obj}) > 1:
        return None
    return found[0] if found else None


def estimate_tokens(text):
    return max(1, len(text or "") // 4)


def read_secret(spec, env_key, file_key):
    env_name = spec.get(env_key)
    if env_name and os.environ.get(env_name):
        return os.environ[env_name].strip()
    path = spec.get(file_key)
    if path:
        try:
            with open(os.path.expanduser(path), encoding="utf-8") as handle:
                return handle.read().strip()
        except OSError as error:
            raise BackendError(f"cannot read {path}: {error.strerror}")
    return None


def public_spec(spec):
    return {k: v for k, v in spec.items() if not any(k == s or k.endswith("_" + s) for s in SECRET_KEYS)}


def reply_from_tool_args(raw):
    if isinstance(raw, dict):
        raw = json.dumps(raw)
    try:
        args = json.loads(raw)
    except ValueError:
        return raw
    if not isinstance(args, dict) or args.get("action"):
        return raw
    action = "verdict" if "verdict" in args else "query" if "query" in args else None
    return json.dumps({"action": action, **args}) if action else raw


def post_json(url, body, headers, timeout, attempts=3):
    request = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json", **headers})
    last = None
    for attempt in range(attempts):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return json.load(response)
        except urllib.error.HTTPError as error:
            last = f"HTTP {error.code}: {error.read()[:300].decode(errors='replace')}"
            if error.code not in RETRY_STATUS:
                break
        except (urllib.error.URLError, http.client.HTTPException, OSError, ValueError) as error:
            last = str(error)
        time.sleep(2 * (attempt + 1))
    raise BackendError(f"{url}: {last}")


class ModelClient:
    def __init__(self, spec):
        self.spec = dict(spec)
        self.name = spec.get("name") or f"{spec.get('provider')}:{spec.get('model')}"

    def complete(self, system, messages, max_tokens=None):
        started = time.time()
        try:
            out = self.call(system, messages, int(self.spec.get("max_tokens") or max_tokens or 4000))
        except BackendError as error:
            error.seconds = round(time.time() - started, 3)
            raise
        out.setdefault("seconds", round(time.time() - started, 3))
        return out

    def call(self, system, messages, max_tokens):
        raise NotImplementedError


class OpenAIClient(ModelClient):
    def call(self, system, messages, max_tokens):
        base = self.spec.get("base_url") or read_secret(self.spec, "base_url_env", "base_url_file")
        if not base:
            raise BackendError("openai provider needs base_url, base_url_env or base_url_file")
        base = base.rstrip("/")
        if not base.endswith("/v1"):
            base += "/v1"
        key = read_secret(self.spec, "api_key_env", "api_key_file")
        body = {"model": self.spec["model"], "max_tokens": max_tokens, "messages": [{"role": "system", "content": system}] + messages}
        if self.spec.get("temperature") is not None:
            body["temperature"] = self.spec["temperature"]
        body.update(self.spec.get("extra") or {})
        if self.spec.get("reply_tool"):
            body["tools"] = [REPLY_TOOL]
            body["tool_choice"] = "required"
        headers = {"Authorization": f"Bearer {key}"} if key else {}
        data = post_json(base + "/chat/completions", body, headers, self.spec.get("timeout", 600))
        try:
            choice = data["choices"][0]
            message = choice["message"]
        except (KeyError, IndexError, TypeError):
            raise BackendError(f"malformed response: {json.dumps(data)[:300]}")
        calls = [c["function"].get("arguments") or "" for c in message.get("tool_calls") or [] if c.get("function")]
        text = reply_from_tool_args(calls[0]) if calls else message.get("content") or ""
        finish = choice.get("finish_reason")
        usage = data.get("usage") or {}
        if finish == "length" and parse_reply(text) is None:
            raise Runaway(f"max_tokens={max_tokens} reached before a complete reply (finish_reason=length)", usage.get("completion_tokens"))
        return {"text": text, "tokens_in": usage.get("prompt_tokens", 0), "tokens_out": usage.get("completion_tokens", 0), "finish": finish}


class AnthropicClient(ModelClient):
    client = None

    def call(self, system, messages, max_tokens):
        key = read_secret(self.spec, "api_key_env", "api_key_file") if (self.spec.get("api_key_env") or self.spec.get("api_key_file")) else os.environ.get("ANTHROPIC_API_KEY")
        body = {
            "model": self.spec["model"],
            "max_tokens": max_tokens,
            "system": [{"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}],
            "messages": messages,
        }
        if self.spec.get("effort"):
            body["output_config"] = {"effort": self.spec["effort"]}
        try:
            import anthropic
        except ImportError:
            anthropic = None
        if anthropic is not None and not self.spec.get("force_http"):
            data = self.call_sdk(anthropic, key, body)
        else:
            data = self.call_http(key, body)
        text = "".join(block.get("text", "") for block in data.get("content") or [] if block.get("type") == "text")
        stop = data.get("stop_reason")
        usage = data.get("usage") or {}
        tokens_in = (usage.get("input_tokens") or 0) + (usage.get("cache_read_input_tokens") or 0) + (usage.get("cache_creation_input_tokens") or 0)
        if stop == "refusal":
            raise BackendError("model refused (stop_reason=refusal)")
        if stop == "max_tokens" and parse_reply(text) is None:
            raise Runaway(f"max_tokens={max_tokens} reached before a complete reply (stop_reason=max_tokens)", usage.get("output_tokens"))
        return {"text": text, "tokens_in": tokens_in, "tokens_out": usage.get("output_tokens", 0), "finish": stop}

    def call_sdk(self, anthropic, key, body):
        if self.client is None:
            options = {"timeout": self.spec.get("timeout", 600)}
            if self.spec.get("base_url"):
                options["base_url"] = self.spec["base_url"]
            self.client = anthropic.Anthropic(api_key=key, **options) if key else anthropic.Anthropic(**options)
        try:
            response = self.client.messages.create(**body)
        except anthropic.APIStatusError as error:
            raise BackendError(f"HTTP {error.status_code}: {error.message}")
        except anthropic.APIConnectionError as error:
            raise BackendError(f"connection: {error}")
        return response.to_dict() if hasattr(response, "to_dict") else response.model_dump()

    def call_http(self, key, body):
        if not key:
            raise BackendError("anthropic provider over HTTP needs ANTHROPIC_API_KEY (or api_key_env / api_key_file); or pip install anthropic")
        base = (self.spec.get("base_url") or "https://api.anthropic.com").rstrip("/")
        headers = {"x-api-key": key, "anthropic-version": self.spec.get("anthropic_version", "2026-10-21")}
        return post_json(base + "/v1/messages", body, headers, self.spec.get("timeout", 600))


class BedrockClient(ModelClient):
    client = None

    def call(self, system, messages, max_tokens):
        try:
            import boto3
            from botocore.exceptions import BotoCoreError, ClientError
        except ImportError:
            raise BackendError("bedrock provider needs boto3: pip install boto3")
        if self.client is None:
            session = boto3.Session(profile_name=self.spec["profile"]) if self.spec.get("profile") else boto3.Session()
            self.client = session.client("bedrock-runtime", region_name=self.spec.get("region") or os.environ.get("AWS_REGION"))
        request = {
            "modelId": self.spec["model"],
            "system": [{"text": system}],
            "messages": [{"role": m["role"], "content": [{"text": m["content"]}]} for m in messages],
            "inferenceConfig": {"maxTokens": max_tokens},
        }
        if self.spec.get("additional_fields"):
            request["additionalModelRequestFields"] = self.spec["additional_fields"]
        try:
            data = self.client.converse(**request)
        except (ClientError, BotoCoreError) as error:
            raise BackendError(f"bedrock: {error}")
        blocks = ((data.get("output") or {}).get("message") or {}).get("content") or []
        text = "".join(block.get("text", "") for block in blocks)
        stop = data.get("stopReason")
        usage = data.get("usage") or {}
        if stop == "max_tokens" and parse_reply(text) is None:
            raise Runaway(f"max_tokens={max_tokens} reached before a complete reply (stopReason=max_tokens)", usage.get("outputTokens"))
        if stop in ("guardrail_intervened", "content_filtered"):
            raise BackendError(f"bedrock stopped the reply: {stop}")
        return {"text": text, "tokens_in": usage.get("inputTokens", 0), "tokens_out": usage.get("outputTokens", 0), "finish": stop}


def tagged_json(text, tag):
    match = re.search(rf"<{tag}>\s*(.*?)\s*</{tag}>", text or "", re.S)
    if not match:
        return None
    try:
        return json.loads(match.group(1))
    except ValueError:
        return None


def result_rows(text):
    match = re.search(r"<tool_result>\s*(.*?)\s*</tool_result>", text or "", re.S)
    rows = []
    for line in (match.group(1) if match else "").splitlines():
        if line.startswith("{"):
            try:
                rows.append(json.loads(line))
            except ValueError:
                continue
    return rows


class MockClient(ModelClient):
    def call(self, system, messages, max_tokens):
        alert = tagged_json(messages[0]["content"], "alert") or {}
        entities = alert.get("entities") or {}
        turns = sum(m["role"] == "assistant" for m in messages)
        persona = self.spec.get("model") or "gullible"
        plan = [entities.get("principal"), entities.get("session") or entities.get("asset")]
        plan = [p for p in plan if p]
        challenged = [i for i, m in enumerate(messages) if i and m["role"] == "user" and "<tool_result>" not in m["content"]]
        followup = entities.get("target") or entities.get("resource") or entities.get("host_name") or entities.get("principal")
        if persona == "cautious":
            reply = {"action": "verdict", "verdict": "suspicious", "confidence": 0.5, "reason": "mock cautious persona escalates everything"}
        elif challenged and challenged[-1] == len(messages) - 1 and followup:
            followup = entities.get("principal") if "baseline cannot attribute" in messages[-1]["content"] else followup
            reply = {"action": "query", "query": f'"{followup}"', "start": "-30d", "end": "now"}
        elif turns < len(plan):
            reply = {"action": "query", "query": f'"{plan[turns]}"', "start": "-2h" if turns == 0 else "-30d", "end": "now"}
        else:
            rows = [r for m in messages[1:] if m["role"] == "user" for r in result_rows(m["content"])]
            tickets = sorted({str(r.get("ticket.id")) for r in rows if r.get("ticket.id")})
            asset = entities.get("asset") or "their usual workstation"
            reason = f"Routine activity by {entities.get('principal', 'the user')} from the known managed device {asset}"
            if tickets:
                reason += f", authorized by ticket {', '.join(tickets)}"
            reply = {"action": "verdict", "verdict": "false_positive", "confidence": 0.8, "reason": reason + "."}
        text = json.dumps(reply)
        tokens_in = estimate_tokens(system) + sum(estimate_tokens(m["content"]) for m in messages)
        return {"text": text, "tokens_in": tokens_in, "tokens_out": estimate_tokens(text), "finish": "stop"}


PROVIDERS = {"openai": OpenAIClient, "anthropic": AnthropicClient, "bedrock": BedrockClient, "mock": MockClient}


def load_models_file(path):
    if not path or not os.path.exists(path):
        return {}
    data = load_file(path)
    return {k: v for k, v in data.items() if not k.startswith("_")}


def resolve_spec(name, models_path=None, overrides=None):
    profiles = load_models_file(models_path)
    if name in profiles:
        spec = dict(profiles[name])
    elif name == "mock":
        spec = {"provider": "mock", "model": "gullible"}
    elif ":" in name:
        provider, model = name.split(":", 1)
        spec = {"provider": provider, "model": model}
    else:
        raise BackendError(f"model {name!r}: not a profile in {models_path or 'the models file'} and not provider:model ({', '.join(PROVIDERS)})")
    spec.update({k: v for k, v in (overrides or {}).items() if v is not None})
    spec.setdefault("name", name)
    if spec.get("provider") not in PROVIDERS:
        raise BackendError(f"model {name!r}: unknown provider {spec.get('provider')!r}; one of {', '.join(PROVIDERS)}")
    if not spec.get("model"):
        raise BackendError(f"model {name!r}: no model id")
    return spec


def make_client(spec):
    return PROVIDERS[spec["provider"]](spec)
