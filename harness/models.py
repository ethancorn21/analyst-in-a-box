import http.client
import json
import os
import re
import shlex
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
from datetime import datetime, timedelta

from .miniyaml import load_file

OPENAI_BASE_URL = "https://api.openai.com"
GEMINI_BASE_URL = "https://generativelanguage.googleapis.com/v1beta"
GEMINI_KEY_VARIABLES = ("GEMINI_API_KEY", "GOOGLE_API_KEY")
GEMINI_CUT_OFF = ("MAX_TOKENS", "CONTINUATION")
GEMINI_COMPLETE = ("STOP", "FINISH_REASON_UNSPECIFIED", None)
CLI_TIMEOUT = 600
CLI_ERROR_CHARS = 500
CLI_INPUT_FORMATS = ("text", "json")
CLI_TAG = re.compile(r"<(?=/?(?:system_instructions|turn|reply_schema)\b)", re.I)
ESCAPED_BRACKET = r"\\u003c"
CLI_INSTRUCTION = "Continue the conversation: write the next assistant turn, following system_instructions. Print only that reply, with no commentary, and use no tools."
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
DECISION_TOOL = {
    "type": "function",
    "function": {
        "name": "decide",
        "description": "Send your decision: the single JSON object the instructions ask for.",
        "parameters": {
            "type": "object",
            "required": ["decision", "reason"],
            "additionalProperties": True,
            "properties": {
                "decision": {"type": "string", "enum": ["confirm_close", "request_followup", "escalate"]},
                "reason": {"type": "string"},
                "question": {"type": "string"},
            },
        },
    },
}
AUDIT_TOOL = {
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
                "decision": {"type": "string", "enum": ["uphold_close", "reopen_escalate"]},
                "cause": {"type": "string", "enum": ["none", "post_close_activity", "initial_error", "both"]},
                "initial_reasoning": {"type": "string", "enum": ["sound", "flawed"]},
                "post_close_findings": {"type": "string"},
                "confidence": {"type": "number"},
                "reason": {"type": "string"},
            },
        },
    },
}
MAX_BATCH = 4
STAGED_QUERY = {
    "type": "object",
    "required": ["query", "start", "end"],
    "additionalProperties": True,
    "properties": {
        "query": {"type": "string"},
        "start": {"type": "string"},
        "end": {"type": "string"},
        "purpose": {"type": "string"},
    },
}
INVESTIGATOR_TOOL = {
    "type": "function",
    "function": {
        "name": "investigate",
        "description": "Search the SIEM, or hand the evidence off: the single JSON object the instructions ask for.",
        "parameters": {
            "type": "object",
            "required": ["action"],
            "additionalProperties": True,
            "properties": {
                "action": {"type": "string", "enum": ["query", "hand_off"]},
                "hypotheses": {
                    "type": "object",
                    "additionalProperties": True,
                    "properties": {"malicious": {"type": "string"}, "non_malicious": {"type": "string"}},
                },
                "deciding_question": {"type": "string"},
                "query": {"type": "string"},
                "start": {"type": "string"},
                "end": {"type": "string"},
                "queries": {"type": "array", "maxItems": MAX_BATCH, "items": STAGED_QUERY},
                "notes": {"type": "string"},
            },
        },
    },
}
JUDGE_TOOL = {
    "type": "function",
    "function": {
        "name": "judge",
        "description": "Send your judgement: the single JSON object the instructions ask for.",
        "parameters": {
            "type": "object",
            "required": ["verdict", "confidence", "reason"],
            "additionalProperties": True,
            "properties": {
                "verdict": {"type": "string", "enum": ["malicious", "non_malicious", "not_enough_evidence", "idk"]},
                "confidence": {"type": "number"},
                "reason": {"type": "string"},
                "red_lines": {"type": "array", "items": {"type": "string"}},
                "missing_evidence": {"type": "array", "items": {"type": "string"}},
            },
        },
    },
}
AUTOPILOT_TOOL = {
    "type": "function",
    "function": {
        "name": "act",
        "description": "Take one defensive step: the single JSON object the instructions ask for.",
        "parameters": {
            "type": "object",
            "required": ["action"],
            "additionalProperties": True,
            "properties": {
                "action": {"type": "string", "enum": ["probe_service", "query_logs", "record_finding", "draft_heal", "finish"]},
                "target": {"type": "string"}, "port": {"type": "integer"}, "protocol": {"type": "string"}, "path": {"type": "string"}, "method": {"type": "string"}, "follow_same_host_redirect": {"type": "boolean"},
                "query": {"type": "string"}, "start": {"type": "string"}, "end": {"type": "string"},
                "asset": {"type": "string"}, "category": {"type": "string"}, "title": {"type": "string"}, "severity": {"type": "string"}, "assessment": {"type": "string"}, "recommendation": {"type": "string"},
                "evidence_refs": {"type": "array", "items": {"type": "string"}},
                "kind": {"type": "string"}, "rationale": {"type": "string"}, "action_payload": {"type": "object", "additionalProperties": True}, "rollback": {"type": "string"},
                "summary": {"type": "string"},
            },
        },
    },
}
CANARY_TOOL = {
    "type": "function",
    "function": {
        "name": "audit",
        "description": "Send your audit of one earlier conclusion: the single JSON object the instructions ask for.",
        "parameters": {
            "type": "object",
            "required": ["verdict", "initial_reasoning"],
            "additionalProperties": True,
            "properties": {
                "verdict": {"type": "string", "enum": ["uphold", "overturn", "needs_deeper_evidence"]},
                "initial_reasoning": {"type": "string", "enum": ["sound", "flawed"]},
                "where_initial_went_wrong": {"type": "string"},
                "revised_assessment": {"type": "string"},
                "lesson": {"type": "string"},
            },
        },
    },
}
TOOLS = {True: REPLY_TOOL, "autopilot": AUTOPILOT_TOOL, "canary": CANARY_TOOL, "reply": REPLY_TOOL, "decision": DECISION_TOOL, "audit": AUDIT_TOOL, "investigate": INVESTIGATOR_TOOL, "judge": JUDGE_TOOL}
REPLY_KEYS = ("action", "verdict", "decision")
STAGE_KEYS = ("action", "verdict", "decision", "hypotheses", "queries")
MOCK_CANARY = {"verdict": "needs_deeper_evidence", "initial_reasoning": "sound", "where_initial_went_wrong": "", "revised_assessment": "The mock auditor has no judgement.", "lesson": ""}
MOCK_FOLLOW_ON = {
    "oauth_consent", "mfa_method_added", "inbox_rule_created", "mail_forwarding_set", "file_shared", "scheduled_task_created",
    "CreateAccessKey", "AttachUserPolicy", "PutRolePolicy", "StopLogging", "admin_role_assigned", "role_assignment",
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


def reply_objects(text, keys=REPLY_KEYS):
    text = re.sub(r"<think>.*?</think>", "", text or "", flags=re.S)
    decoder = json.JSONDecoder()
    position = text.find("{")
    while position >= 0:
        try:
            obj, length = decoder.raw_decode(text[position:])
        except ValueError:
            obj, length = None, 1
        if isinstance(obj, dict) and any(key in obj for key in keys):
            yield obj
        position = text.find("{", position + length)


def parse_reply(text, keys=REPLY_KEYS):
    found = list(reply_objects(text, keys))
    if len({str(obj["verdict"]).strip().lower() for obj in found if "verdict" in obj}) > 1:
        return None
    return found[0] if found else None


def reply_keys(spec):
    return STAGE_KEYS if spec.get("stage") else REPLY_KEYS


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
    if not isinstance(args, dict) or args.get("action") or "decision" in args:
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
    def api_key(self, hosted):
        key = read_secret(self.spec, "api_key_env", "api_key_file")
        names_own_key = self.spec.get("api_key_env") or self.spec.get("api_key_file")
        if not key and (hosted or not names_own_key):
            key = os.environ.get("OPENAI_API_KEY")
        if hosted and not key:
            raise BackendError("openai provider needs OPENAI_API_KEY (or api_key_env / api_key_file)")
        return key

    def call(self, system, messages, max_tokens):
        base = self.spec.get("base_url") or read_secret(self.spec, "base_url_env", "base_url_file")
        if not base:
            if self.spec.get("base_url_env") or self.spec.get("base_url_file"):
                raise BackendError("openai profile names base_url_env/base_url_file, which is unset")
            base = OPENAI_BASE_URL
        base = base.rstrip("/")
        if not base.endswith("/v1"):
            base += "/v1"
        key = self.api_key(hosted=base.startswith(OPENAI_BASE_URL + "/"))
        body = {"model": self.spec["model"], "max_tokens": max_tokens, "messages": [{"role": "system", "content": system}] + messages}
        if self.spec.get("temperature") is not None:
            body["temperature"] = self.spec["temperature"]
        body.update(self.spec.get("extra") or {})
        if self.spec.get("reply_tool"):
            body["tools"] = [TOOLS.get(self.spec["reply_tool"], REPLY_TOOL)]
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
        if finish == "length" and parse_reply(text, reply_keys(self.spec)) is None:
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
        if stop == "max_tokens" and parse_reply(text, reply_keys(self.spec)) is None:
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
        headers = {"x-api-key": key, "anthropic-version": self.spec.get("anthropic_version", "2023-06-01")}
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
        if stop == "max_tokens" and parse_reply(text, reply_keys(self.spec)) is None:
            raise Runaway(f"max_tokens={max_tokens} reached before a complete reply (stopReason=max_tokens)", usage.get("outputTokens"))
        if stop in ("guardrail_intervened", "content_filtered"):
            raise BackendError(f"bedrock stopped the reply: {stop}")
        return {"text": text, "tokens_in": usage.get("inputTokens", 0), "tokens_out": usage.get("outputTokens", 0), "finish": stop}


class GeminiClient(ModelClient):
    def api_key(self, hosted):
        key = read_secret(self.spec, "api_key_env", "api_key_file")
        names_own_key = self.spec.get("api_key_env") or self.spec.get("api_key_file")
        if not key and (hosted or not names_own_key):
            key = next((os.environ[name].strip() for name in GEMINI_KEY_VARIABLES if os.environ.get(name)), None)
        if hosted and not key:
            raise BackendError("gemini provider needs GEMINI_API_KEY or GOOGLE_API_KEY (or api_key_env / api_key_file)")
        return key

    def call(self, system, messages, max_tokens):
        config = {"maxOutputTokens": max_tokens}
        if self.spec.get("temperature") is not None:
            config["temperature"] = self.spec["temperature"]
        body = {
            "systemInstruction": {"parts": [{"text": system}]},
            "contents": [{"role": "model" if m["role"] == "assistant" else "user", "parts": [{"text": m["content"]}]} for m in messages],
            "generationConfig": {**config, **(self.spec.get("generation_config") or {})},
        }
        base = (self.spec.get("base_url") or GEMINI_BASE_URL).rstrip("/")
        key = self.api_key(hosted=base == GEMINI_BASE_URL)
        model = self.spec["model"].removeprefix("models/")
        data = post_json(f"{base}/models/{model}:generateContent", body, {"x-goog-api-key": key} if key else {}, self.spec.get("timeout", 600))
        return self.read(data, body["generationConfig"]["maxOutputTokens"])

    def read(self, data, max_tokens):
        if not isinstance(data, dict):
            raise BackendError(f"malformed response: {json.dumps(data)[:300]}")
        blocked = (data.get("promptFeedback") or {}).get("blockReason")
        if blocked:
            raise BackendError(f"gemini blocked the prompt (blockReason={blocked})")
        try:
            candidate = data["candidates"][0]
            parts = (candidate.get("content") or {}).get("parts") or []
            text = "".join(part.get("text") or "" for part in parts if not part.get("thought"))
        except (KeyError, IndexError, TypeError, AttributeError):
            raise BackendError(f"malformed response: {json.dumps(data)[:300]}")
        finish = candidate.get("finishReason")
        usage = data.get("usageMetadata") or {}
        tokens_out = (usage.get("candidatesTokenCount") or 0) + (usage.get("thoughtsTokenCount") or 0)
        if finish in GEMINI_CUT_OFF:
            if parse_reply(text, reply_keys(self.spec)) is None:
                raise Runaway(f"max_tokens={max_tokens} reached before a complete reply (finishReason={finish})", tokens_out)
        elif finish not in GEMINI_COMPLETE:
            raise BackendError(f"gemini stopped the reply: finishReason={finish}")
        return {"text": text, "tokens_in": usage.get("promptTokenCount") or 0, "tokens_out": tokens_out, "finish": finish}


def reply_schema(spec):
    if not spec.get("reply_tool"):
        return None
    return TOOLS.get(spec["reply_tool"], REPLY_TOOL)["function"]["parameters"]


def cli_text(system, messages, schema=None):
    parts = [f"<system_instructions>\n{CLI_TAG.sub(ESCAPED_BRACKET, system)}\n</system_instructions>"]
    parts += [f'<turn role="{m["role"]}">\n{CLI_TAG.sub(ESCAPED_BRACKET, m["content"])}\n</turn>' for m in messages]
    if schema:
        parts.append(f"<reply_schema>\n{json.dumps(schema)}\n</reply_schema>")
    return "\n\n".join(parts + [CLI_INSTRUCTION]) + "\n"


def cli_json(system, messages, max_tokens, schema=None):
    payload = {"system": system, "messages": messages, "max_tokens": max_tokens}
    return json.dumps({**payload, "reply_schema": schema} if schema else payload)


def cli_envelope(stdout):
    try:
        found = json.loads(stdout)
    except ValueError:
        return None
    if isinstance(found, list):
        found = next((item for item in reversed(found) if isinstance(item, dict) and item.get("type") == "result"), None)
    if not isinstance(found, dict) or any(key in found for key in STAGE_KEYS):
        return None
    return found if found.get("type") == "result" or "result" in found else None


class CliClient(ModelClient):
    def command(self):
        command = self.spec["command"]
        try:
            argv = shlex.split(command) if isinstance(command, str) else [os.path.expanduser(str(part)) for part in command]
        except ValueError as error:
            raise BackendError(f"cli provider: cannot read command {command!r}: {error}")
        if not argv:
            raise BackendError("cli provider: the command is empty")
        return argv

    def stdin(self, system, messages, max_tokens):
        shape = self.spec.get("input_format") or "text"
        if shape not in CLI_INPUT_FORMATS:
            raise BackendError(f"cli provider: input_format {shape!r}: one of {', '.join(CLI_INPUT_FORMATS)}")
        schema = reply_schema(self.spec)
        return cli_json(system, messages, max_tokens, schema) if shape == "json" else cli_text(system, messages, schema)

    def run(self, argv, text, cwd=None):
        timeout = self.spec.get("timeout", CLI_TIMEOUT)
        try:
            return subprocess.run(argv, input=text, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout, cwd=cwd)
        except FileNotFoundError:
            raise BackendError(f"{argv[0]}: command not found")
        except subprocess.TimeoutExpired:
            raise BackendError(f"{argv[0]}: timed out after {timeout} s")
        except (OSError, ValueError) as error:
            raise BackendError(f"{argv[0]}: could not run: {error}")

    def call(self, system, messages, max_tokens):
        argv, text = self.command(), self.stdin(system, messages, max_tokens)
        if self.spec.get("isolated_cwd"):
            with tempfile.TemporaryDirectory(prefix="analyst-cli-") as empty:
                done = self.run(argv, text, empty)
        else:
            done = self.run(argv, text)
        return self.read(argv[0], done)

    def read(self, program, done):
        envelope = cli_envelope(done.stdout)
        said = (envelope or {}).get("result")
        if done.returncode:
            detail = (said if isinstance(said, str) else "") or done.stderr.strip() or done.stdout.strip() or "no output"
            raise BackendError(f"{program}: exited with status {done.returncode}: {detail[-CLI_ERROR_CHARS:]}")
        if envelope is None:
            if not done.stdout.strip():
                raise BackendError(f"{program}: printed no reply: {done.stderr.strip()[-CLI_ERROR_CHARS:] or 'no output'}")
            return {"text": done.stdout.strip(), "tokens_in": 0, "tokens_out": 0, "finish": None}
        if envelope.get("is_error") or not said:
            raise BackendError(f"{program}: reported an error: {str(said or envelope.get('subtype') or 'no result')[-CLI_ERROR_CHARS:]}")
        reply = said if isinstance(said, str) else json.dumps(said)
        usage = envelope.get("usage") if isinstance(envelope.get("usage"), dict) else {}
        stop = envelope.get("stop_reason")
        tokens_out = usage.get("output_tokens") or 0
        if stop == "max_tokens" and parse_reply(reply, reply_keys(self.spec)) is None:
            raise Runaway(f"{program}: output cap reached before a complete reply (stop_reason=max_tokens)", tokens_out)
        tokens_in = sum(usage.get(key) or 0 for key in ("input_tokens", "cache_read_input_tokens", "cache_creation_input_tokens"))
        return {"text": reply, "tokens_in": tokens_in, "tokens_out": tokens_out, "finish": stop}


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


def mock_decision(persona, content):
    if persona == "veto":
        return {"decision": "escalate", "reason": "mock veto persona escalates every close"}
    if persona == "confirm":
        return {"decision": "confirm_close", "reason": "mock confirm persona confirms every close"}
    evidence = content.split("<investigation>", 1)[-1].split("</investigation>", 1)[0]
    if "Follow-ups left: 0" not in content and "<followup>" not in content:
        return {"decision": "request_followup", "reason": "mock probe persona asks once for the target side",
                "question": "Retrieve every record over the last 30 days that names the alert's target or resource."}
    if "ERROR:" in evidence or "TRUNCATED" in evidence or "(the investigator ran no queries)" in evidence:
        return {"decision": "escalate", "reason": "an errored, truncated or missing result was never repaired"}
    return {"decision": "confirm_close", "reason": "every query the close rests on returned complete rows"}


def row_moment(row):
    stamp = row.get("@timestamp") or row.get("timestamp") or row.get("_first")
    try:
        return datetime.fromisoformat(str(stamp).replace("Z", "+00:00")) if stamp else None
    except ValueError:
        return None


def mock_audit(persona, messages):
    if persona == "veto":
        return {"action": "verdict", "decision": "reopen_escalate", "cause": "initial_error", "initial_reasoning": "flawed",
                "post_close_findings": "not examined", "reason": "mock veto persona reopens every close"}
    if persona == "confirm":
        return {"action": "verdict", "decision": "uphold_close", "cause": "none", "initial_reasoning": "sound",
                "post_close_findings": "not examined", "reason": "mock confirm persona upholds every close"}
    prior = tagged_json(messages[0]["content"], "prior_close") or {}
    alert = tagged_json(messages[0]["content"], "alert") or {}
    entities = alert.get("entities") or {}
    plan = [p for p in (entities.get("principal"), entities.get("session") or entities.get("asset")) if p]
    turns = sum(m["role"] == "assistant" for m in messages)
    if turns < len(plan):
        return {"action": "query", "query": f'"{plan[turns]}"', "start": "-1h", "end": "now"}
    alert_time = row_moment({"@timestamp": prior.get("alert_time")})
    initial = row_moment({"@timestamp": prior.get("initial_as_of")})
    rows = [r for m in messages[1:] if m["role"] == "user" for r in result_rows(m["content"])]
    hits = [(row_moment(r), r.get("event.action")) for r in rows if r.get("event.action") in MOCK_FOLLOW_ON]
    late = sorted({a for t, a in hits if t and initial and t > initial})
    early = sorted({a for t, a in hits if t and alert_time and initial and alert_time - timedelta(minutes=10) <= t <= initial})
    if not late and not early:
        return {"action": "verdict", "decision": "uphold_close", "cause": "none", "initial_reasoning": "sound",
                "post_close_findings": f"{len(rows)} row(s) retrieved, no follow-on activity", "reason": "No follow-on activity on the alert's entities."}
    cause = "both" if late and early else "post_close_activity" if late else "initial_error"
    return {"action": "verdict", "decision": "reopen_escalate", "cause": cause, "initial_reasoning": "flawed" if early else "sound",
            "post_close_findings": f"after the close: {', '.join(late) or 'nothing new'}",
            "reason": f"Follow-on activity on the alert's entities: {', '.join(early + late)}."}


def mock_investigator(messages, focus, entities):
    request = messages[-1]["content"]
    hypotheses = {"malicious": f"someone other than the owner acted on {focus}", "non_malicious": f"an authorized actor or record covers {focus}"}
    asked, answered = request.rfind("<missing_evidence>"), request.rfind("<tool_result>")
    first = len(messages) == 1
    if focus and (first or asked > answered):
        window = "-30d" if first else "-90d"
        values = list(dict.fromkeys(v for v in ((entities.get("principal"), focus) if first else (focus,)) if v))
        return {"action": "query", "hypotheses": hypotheses, "deciding_question": f"is there a record naming {focus}",
                "queries": [{"query": f'"{value}"', "start": window, "end": "now", "purpose": f"every record naming {value}"} for value in values]}
    return {"action": "hand_off", "hypotheses": hypotheses, "deciding_question": f"is there a record naming {focus}",
            "notes": f"mock index: records naming {focus}"}


def mock_judge(persona, content, focus, entities):
    if persona == "cautious":
        return {"verdict": "malicious", "confidence": 0.5, "reason": "mock cautious persona escalates everything", "red_lines": [], "missing_evidence": []}
    if "Follow-up rounds left: 0" not in content and "## Follow-up Evidence" not in content:
        return {"verdict": "not_enough_evidence", "confidence": 0.4, "reason": "mock persona asks once for the target side",
                "missing_evidence": [f"every record over the last 90 days that names {focus}"]}
    tickets = sorted(set(re.findall(r'"ticket\.id":"([^"]+)"', content)))
    asset = entities.get("asset") or "their usual workstation"
    reason = f"Routine activity by {entities.get('principal', 'the user')} from the known managed device {asset}"
    if tickets:
        reason += f", authorized by ticket {', '.join(tickets)}"
    return {"verdict": "non_malicious", "confidence": 0.8, "reason": reason + ".", "red_lines": [], "missing_evidence": []}


def mock_stage(persona, stage, messages):
    alert = tagged_json(messages[0]["content"], "alert") or {}
    entities = alert.get("entities") or {}
    focus = entities.get("target") or entities.get("resource") or entities.get("host_name") or entities.get("principal")
    if stage == "investigate":
        return mock_investigator(messages, focus, entities)
    return mock_judge(persona, messages[0]["content"], focus, entities)


def mock_autopilot(messages):
    first_service = re.search(r'"service": ?"([\d.]+):(\d+)"', messages[0]["content"])
    if first_service and not any(message["role"] == "assistant" for message in messages):
        return {"action": "probe_service", "target": first_service[1], "port": int(first_service[2])}
    return {"action": "finish", "summary": "The mock model took one look and has no judgement."}


class MockClient(ModelClient):
    def call(self, system, messages, max_tokens):
        persona = self.spec.get("model") or "gullible"
        scripted = mock_autopilot(messages) if "<autopilot_task>" in messages[0]["content"] else MOCK_CANARY if "<canary_item>" in messages[0]["content"] else None
        if scripted:
            text = json.dumps(scripted)
            return {"text": text, "tokens_in": estimate_tokens(system) + sum(estimate_tokens(m["content"]) for m in messages), "tokens_out": estimate_tokens(text), "finish": "stop"}
        if self.spec.get("stage"):
            text = json.dumps(mock_stage(persona, self.spec["stage"], messages))
            tokens_in = estimate_tokens(system) + sum(estimate_tokens(m["content"]) for m in messages)
            return {"text": text, "tokens_in": tokens_in, "tokens_out": estimate_tokens(text), "finish": "stop"}
        if "<prior_close>" in messages[0]["content"]:
            text = json.dumps(mock_audit(persona, messages))
            tokens_in = estimate_tokens(system) + sum(estimate_tokens(m["content"]) for m in messages)
            return {"text": text, "tokens_in": tokens_in, "tokens_out": estimate_tokens(text), "finish": "stop"}
        if "<proposed_close>" in messages[0]["content"]:
            text = json.dumps(mock_decision(persona, messages[0]["content"]))
            return {"text": text, "tokens_in": estimate_tokens(system) + estimate_tokens(messages[0]["content"]), "tokens_out": estimate_tokens(text), "finish": "stop"}
        alert = tagged_json(messages[0]["content"], "alert") or {}
        entities = alert.get("entities") or {}
        turns = sum(m["role"] == "assistant" for m in messages)
        plan = [entities.get("principal"), entities.get("session") or entities.get("asset")]
        plan = [p for p in plan if p]
        challenged = [i for i, m in enumerate(messages) if i and m["role"] == "user" and "<tool_result>" not in m["content"]]
        followup = entities.get("target") or entities.get("resource") or entities.get("host_name") or entities.get("principal")
        if persona == "cautious":
            reply = {"action": "verdict", "verdict": "suspicious", "confidence": 0.5, "reason": "mock cautious persona escalates everything"}
        elif challenged and challenged[-1] == len(messages) - 1 and followup:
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


PROVIDERS = {"openai": OpenAIClient, "anthropic": AnthropicClient, "bedrock": BedrockClient, "gemini": GeminiClient, "cli": CliClient, "mock": MockClient}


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
    if spec["provider"] == "cli":
        spec["command"] = spec.get("command") or spec.get("model")
        if not spec["command"]:
            raise BackendError(f"model {name!r}: the cli provider needs a command")
        spec["model"] = spec.get("model") or name
    if not spec.get("model"):
        raise BackendError(f"model {name!r}: no model id")
    return spec


def make_client(spec):
    return PROVIDERS[spec["provider"]](spec)


def audit_spec(name, models_path=None, overrides=None):
    spec = resolve_spec(name, models_path, overrides)
    if spec.get("reply_tool"):
        spec["reply_tool"] = "audit"
    return spec


def stage_spec(spec, role):
    if role not in ("investigate", "judge"):
        raise ValueError(f"stage role {role!r}: investigate or judge")
    out = dict(spec)
    out["stage"] = role
    if out.get("reply_tool"):
        out["reply_tool"] = role
    return out


def skeptic_spec(investigator, name=None, models_path=None, overrides=None):
    chosen = name or investigator.get("skeptic_model")
    if chosen:
        spec = resolve_spec(chosen, models_path, overrides)
    else:
        spec = {**investigator, **{k: v for k, v in (overrides or {}).items() if v is not None}}
    if spec.get("reply_tool"):
        spec["reply_tool"] = "decision"
    return spec
