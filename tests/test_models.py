import json
import os
import sys
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock

from harness import models
from harness.models import BackendError, Runaway, make_client, parse_reply, public_spec, resolve_spec

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class FakeServer:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                owner.requests.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
                status, payload = owner.responses.pop(0)
                data = json.dumps(payload).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def log_message(self, *args):
                pass

        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def chat(content=None, tool_args=None, finish="stop"):
    message = {"role": "assistant", "content": content}
    if tool_args is not None:
        message["tool_calls"] = [{"type": "function", "function": {"name": "reply", "arguments": tool_args}}]
    return {"choices": [{"message": message, "finish_reason": finish}], "usage": {"prompt_tokens": 100, "completion_tokens": 20}}


MESSAGES = [{"role": "user", "content": "<alert>{}</alert>"}]


class OpenAICompatible(unittest.TestCase):
    def client(self, server, **extra):
        return make_client({"provider": "openai", "model": "qwen4", "base_url": server.url, **extra})

    def test_reply_tool_transport_returns_tool_arguments_as_the_reply(self):
        server = FakeServer([(200, chat(tool_args=json.dumps({"verdict": "suspicious", "reason": "x"})))])
        try:
            out = self.client(server, reply_tool=True).complete("sys", MESSAGES, 500)
        finally:
            server.close()
        sent = server.requests[0]
        self.assertEqual(sent["path"], "/v1/chat/completions")
        self.assertEqual(sent["body"]["tool_choice"], "required")
        self.assertEqual(sent["body"]["tools"][0]["function"]["name"], "reply")
        self.assertEqual(parse_reply(out["text"]), {"action": "verdict", "verdict": "suspicious", "reason": "x"})
        self.assertEqual((out["tokens_in"], out["tokens_out"]), (100, 20))

    def test_length_stop_without_a_reply_is_a_runaway(self):
        server = FakeServer([(200, chat(content="", finish="length")), (200, chat(tool_args='{"action": "verdict", "reason": "cut', finish="length"))])
        try:
            with self.assertRaises(Runaway):
                self.client(server).complete("sys", MESSAGES, 500)
            with self.assertRaises(Runaway):
                self.client(server, reply_tool=True).complete("sys", MESSAGES, 500)
        finally:
            server.close()

    def test_length_stop_with_a_complete_reply_is_accepted(self):
        server = FakeServer([(200, chat(content='{"action": "verdict", "verdict": "unknown", "reason": "r"}', finish="length"))])
        try:
            out = self.client(server).complete("sys", MESSAGES, 500)
        finally:
            server.close()
        self.assertEqual(parse_reply(out["text"])["verdict"], "unknown")

    def test_transient_errors_are_retried(self):
        server = FakeServer([(503, {"error": "busy"}), (200, chat(content='{"action": "verdict", "verdict": "unknown"}'))])
        try:
            with mock.patch.object(models.time, "sleep"):
                out = self.client(server).complete("sys", MESSAGES, 500)
        finally:
            server.close()
        self.assertIn("unknown", out["text"])
        self.assertEqual(len(server.requests), 2)

    def test_client_errors_are_not_retried(self):
        server = FakeServer([(400, {"error": "bad"})])
        try:
            with mock.patch.object(models.time, "sleep"), self.assertRaises(BackendError):
                self.client(server).complete("sys", MESSAGES, 500)
        finally:
            server.close()
        self.assertEqual(len(server.requests), 1)

    def test_api_key_from_env_is_sent_as_bearer(self):
        server = FakeServer([(200, chat(content='{"verdict": "unknown"}'))])
        try:
            with mock.patch.dict(os.environ, {"TEST_KEY": "sekrit"}):
                self.client(server, api_key_env="TEST_KEY").complete("sys", MESSAGES, 500)
        finally:
            server.close()
        self.assertEqual(server.requests[0]["headers"]["authorization"], "Bearer sekrit")


class OpenAIHosted(unittest.TestCase):
    def send(self, spec, environ):
        with mock.patch.dict(os.environ, environ, clear=True), \
                mock.patch.object(models, "post_json", return_value=chat(content='{"verdict": "unknown"}')) as post:
            make_client(spec).complete("sys", MESSAGES, 500)
        url, _, headers, _ = post.call_args.args
        return url, headers

    def test_provider_model_string_defaults_to_the_openai_api_and_key(self):
        url, headers = self.send(resolve_spec("openai:gpt-4o"), {"OPENAI_API_KEY": "sekrit"})
        self.assertEqual(url, "https://api.openai.com/v1/chat/completions")
        self.assertEqual(headers, {"Authorization": "Bearer sekrit"})

    def test_missing_key_for_the_openai_api_is_a_clear_error(self):
        for base in ({}, {"base_url": "https://api.openai.com/v1"}):
            with mock.patch.dict(os.environ, {}, clear=True), mock.patch.object(models, "post_json") as post:
                with self.assertRaisesRegex(BackendError, "needs OPENAI_API_KEY"):
                    make_client({**resolve_spec("openai:gpt-4o"), **base}).complete("sys", MESSAGES, 500)
            post.assert_not_called()

    def test_custom_server_without_a_key_still_works(self):
        url, headers = self.send({"provider": "openai", "model": "m", "base_url": "http://box:8000"}, {})
        self.assertEqual((url, headers), ("http://box:8000/v1/chat/completions", {}))

    def test_openai_key_is_not_sent_to_a_server_whose_profile_names_another_key(self):
        spec = {"provider": "openai", "model": "m", "base_url": "http://box:8000", "api_key_env": "BOX_TOKEN"}
        self.assertEqual(self.send(spec, {"OPENAI_API_KEY": "sekrit"})[1], {})
        del spec["api_key_env"]
        self.assertEqual(self.send(spec, {"OPENAI_API_KEY": "sekrit"})[1], {"Authorization": "Bearer sekrit"})

    def test_profile_naming_unset_base_url_env_does_not_fall_back_to_openai(self):
        spec = resolve_spec("openai-compatible", os.path.join(ROOT, "config", "models.json"))
        with mock.patch.dict(os.environ, {"OPENAI_API_KEY": "sekrit"}, clear=True), mock.patch.object(models, "post_json") as post:
            with self.assertRaisesRegex(BackendError, "base_url_env"):
                make_client(spec).complete("sys", MESSAGES, 500)
        post.assert_not_called()


def anthropic_reply(text, stop="end_turn"):
    return {"content": [{"type": "text", "text": text}] if text else [], "stop_reason": stop,
            "usage": {"input_tokens": 10, "output_tokens": 5, "cache_read_input_tokens": 90}}


class AnthropicHttpFallback(unittest.TestCase):
    def client(self, server):
        return make_client({"provider": "anthropic", "model": "claude-opus-5-5", "base_url": server.url, "force_http": True, "api_key_env": "TEST_ANTHROPIC"})

    def test_messages_request_shape_and_usage(self):
        server = FakeServer([(200, anthropic_reply('{"action": "verdict", "verdict": "suspicious"}'))])
        try:
            with mock.patch.dict(os.environ, {"TEST_ANTHROPIC": "k"}):
                out = self.client(server).complete("system text", MESSAGES, 16000)
        finally:
            server.close()
        sent = server.requests[0]
        self.assertEqual(sent["path"], "/v1/messages")
        self.assertEqual(sent["headers"]["x-api-key"], "k")
        self.assertEqual(sent["headers"]["anthropic-version"], "2023-06-01")
        self.assertEqual(sent["body"]["system"][0]["text"], "system text")
        self.assertNotIn("temperature", sent["body"])
        self.assertNotIn("tool_choice", sent["body"])
        self.assertEqual(out["tokens_in"], 100)

    def test_max_tokens_stop_is_a_runaway_and_refusal_is_an_error(self):
        server = FakeServer([(200, anthropic_reply("", "max_tokens")), (200, anthropic_reply("", "refusal"))])
        try:
            with mock.patch.dict(os.environ, {"TEST_ANTHROPIC": "k"}):
                with self.assertRaises(Runaway):
                    self.client(server).complete("s", MESSAGES, 100)
                with self.assertRaises(BackendError):
                    self.client(server).complete("s", MESSAGES, 100)
        finally:
            server.close()

    def test_missing_key_over_http_is_a_clear_error(self):
        client = make_client({"provider": "anthropic", "model": "m", "force_http": True, "api_key_env": "NO_SUCH_VAR_XYZ"})
        with mock.patch.dict(os.environ, {}, clear=False), self.assertRaises(BackendError):
            client.complete("s", MESSAGES, 100)


class Bedrock(unittest.TestCase):
    def fake_boto3(self, response):
        calls = []

        class Client:
            def converse(self, **request):
                calls.append(request)
                return response

        boto3 = types.ModuleType("boto3")
        boto3.Session = lambda **kw: types.SimpleNamespace(client=lambda service, region_name=None: Client())
        exceptions = types.ModuleType("botocore.exceptions")
        exceptions.ClientError = type("ClientError", (Exception,), {})
        exceptions.BotoCoreError = type("BotoCoreError", (Exception,), {})
        botocore = types.ModuleType("botocore")
        botocore.exceptions = exceptions
        return {"boto3": boto3, "botocore": botocore, "botocore.exceptions": exceptions}, calls

    def test_converse_request_and_reply(self):
        modules, calls = self.fake_boto3({"output": {"message": {"content": [{"text": '{"verdict": "unknown"}'}]}}, "stopReason": "end_turn", "usage": {"inputTokens": 7, "outputTokens": 3}})
        with mock.patch.dict(sys.modules, modules):
            out = make_client({"provider": "bedrock", "model": "some.model-id", "region": "us-east-1"}).complete("sys", MESSAGES, 800)
        self.assertEqual(calls[0]["modelId"], "some.model-id")
        self.assertEqual(calls[0]["system"], [{"text": "sys"}])
        self.assertEqual(calls[0]["messages"][0]["content"], [{"text": MESSAGES[0]["content"]}])
        self.assertEqual(calls[0]["inferenceConfig"], {"maxTokens": 800})
        self.assertEqual((out["tokens_in"], out["tokens_out"]), (7, 3))

    def test_max_tokens_is_a_runaway(self):
        modules, _ = self.fake_boto3({"output": {"message": {"content": []}}, "stopReason": "max_tokens", "usage": {}})
        with mock.patch.dict(sys.modules, modules), self.assertRaises(Runaway):
            make_client({"provider": "bedrock", "model": "m"}).complete("sys", MESSAGES, 800)


class Specs(unittest.TestCase):
    def test_profiles_and_provider_model_strings(self):
        path = os.path.join(ROOT, "config", "models.json")
        self.assertEqual(resolve_spec("qwen4", path)["reply_tool"], True)
        self.assertEqual(resolve_spec("openai", path)["model"], "gpt-4o")
        self.assertEqual(resolve_spec("anthropic:claude-opus-5-5", path)["provider"], "anthropic")
        self.assertEqual(resolve_spec("mock")["provider"], "mock")
        with self.assertRaises(BackendError):
            resolve_spec("nonsense", path)
        with self.assertRaises(BackendError):
            resolve_spec("cohere:x", path)

    def test_public_spec_drops_secrets(self):
        spec = public_spec({"provider": "openai", "model": "m", "api_key": "s", "token": "t", "api_key_env": "OPENAI_API_KEY"})
        self.assertEqual(spec, {"provider": "openai", "model": "m", "api_key_env": "OPENAI_API_KEY"})


class RunawayInRunner(unittest.TestCase):
    def test_runaway_escalates_and_is_counted(self):
        from harness.runner import investigate
        from harness.scorer import score

        class Exploding:
            spec = {"provider": "x", "model": "x"}

            def complete(self, system, messages, max_tokens=None):
                raise Runaway("max_tokens reached")

        alert = {"alert_id": "A", "time": "2026-11-05T09:12:00Z", "module": "m", "rule_id": "r", "entities": {}}
        case = investigate(alert, None, Exploding(), "sys", max_turns=2)
        self.assertEqual((case["error_kind"], case["outcome"]), ("runaway", "escalated"))
        summary = score([case], {"A": {"alert_id": "A", "label": "benign"}})
        self.assertEqual((summary["runaways"], summary["needless"]), (1, 1))


if __name__ == "__main__":
    unittest.main()
