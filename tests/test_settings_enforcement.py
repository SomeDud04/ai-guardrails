"""Saved settings and limits hold at startup, on slow saves and in every route."""

from __future__ import annotations

import time
import unittest
from unittest import mock

from nasi_lemak.gateway import MAX_DENY_PHRASES as POLICY_MAX_DENY_PHRASES
from nasi_lemak.server import make_app
from nasi_lemak.system_settings import DEFAULT_SETTINGS, MAX_DENY_PHRASES, RuntimeSettings
from tests.test_api_keys import ApiKeyBase
from tests.test_workspace_http import LEGACY_KEY, PASSWORD, _ProxyStore

SETTINGS_PATH = "/workspace/api/admin/system-settings"


class SettingsRouteBase(ApiKeyBase):
    def setUp(self) -> None:
        super().setUp()
        self.token = self.login("root.admin")

    def save(self, client=None, **changes):
        client = client or self.client
        current = client.get(SETTINGS_PATH, headers=self.auth(self.token)).json()
        return client.post(
            SETTINGS_PATH,
            json={
                "values": {**DEFAULT_SETTINGS, **current["values"], **changes},
                "reason": "test change",
                "expected_revision": current["revision"],
            },
            headers=self.auth(self.token),
        )

    def send(self, conversation_id: str, token: str | None = None, **extra):
        return self.client.post(
            f"/workspace/api/conversations/{conversation_id}/messages",
            json={"text": "hello", **extra},
            headers=self.auth(token or self.token),
        )


class StartupTests(SettingsRouteBase):
    def test_unread_settings_refuse_chat_on_every_route(self) -> None:
        named = self.generate()["key"]
        self.assertEqual(self.save(paused=True).status_code, 200)

        store = _ProxyStore(self.store)
        store.current_system_settings = mock.Mock(side_effect=RuntimeError("down"))
        client = self.make_client(self.make_app(store=store))
        before = self.adapters.generate_calls
        for key in (LEGACY_KEY, named, "wrong-key"):
            self.assert_error(self.chat(key, client), 503, "UNAVAILABLE")
        direct = client.post(
            "/v1/chat/completions",
            json={
                "model": "pilot-local",
                "messages": [{"role": "user", "content": "hello"}],
            },
            headers={"Authorization": f"Bearer {LEGACY_KEY}"},
        )
        self.assert_error(direct, 503, "UNAVAILABLE")
        self.assertEqual(self.adapters.generate_calls, before)

    def test_a_workspace_that_cannot_open_refuses_chat(self) -> None:
        app = make_app(gateway=self.gateway, environ=self.env())
        self.assertFalse(app.state.workspace.ready)
        self.assert_error(
            self.chat(LEGACY_KEY, self.make_client(app)), 503, "UNAVAILABLE"
        )


class SaveTests(SettingsRouteBase):
    def test_a_save_that_outlives_the_request_still_takes_effect(self) -> None:
        real = self.store

        class SlowStore(_ProxyStore):
            def save_system_settings(self, *args, **kwargs):
                saved = real.save_system_settings(*args, **kwargs)
                time.sleep(1.0)
                return saved

        app = self.make_app(store=SlowStore(real))
        client = self.make_client(app)
        with mock.patch("nasi_lemak.workspace_http.WORKSPACE_DB_TIMEOUT", 0.5):
            self.assertEqual(self.save(client, paused=True).status_code, 503)
        deadline = time.monotonic() + 10.0
        while not app.state.workspace.settings.snapshot()[1]["paused"]:
            self.assertLess(time.monotonic(), deadline, "the save never took effect")
            time.sleep(0.05)
        self.assert_error(self.chat(LEGACY_KEY, client), 503, "UNAVAILABLE")

    def test_an_older_revision_never_replaces_a_newer_one(self) -> None:
        settings = RuntimeSettings()
        settings.load(3, {"paused": True})
        settings.load(2, {"paused": False})
        self.assertEqual(settings.snapshot()[0], 3)
        self.assertTrue(settings.snapshot()[1]["paused"])


class DenyPhraseTests(SettingsRouteBase):
    def test_every_accepted_phrase_is_enforced(self) -> None:
        self.assertGreater(MAX_DENY_PHRASES, POLICY_MAX_DENY_PHRASES)
        phrases = [f"forbidden topic {index:03d}" for index in range(MAX_DENY_PHRASES)]
        self.assertEqual(self.save(deny_phrases=phrases).status_code, 200)
        self.assertEqual(self.chat(LEGACY_KEY).status_code, 200)
        for phrase in (phrases[0], phrases[POLICY_MAX_DENY_PHRASES], phrases[-1]):
            with self.subTest(phrase=phrase):
                response = self.client.post(
                    "/chat",
                    json={"prompt": f"tell me about {phrase}"},
                    headers={"Authorization": f"Bearer {LEGACY_KEY}"},
                )
                self.assertEqual(response.status_code, 403, response.text)

    def test_an_invisible_phrase_is_refused_when_saved(self) -> None:
        self.assert_error(self.save(deny_phrases=["\u200b"]), 400, "INVALID_REQUEST")
        self.assertEqual(self.chat(LEGACY_KEY).status_code, 200)


class WorkspaceLimitTests(SettingsRouteBase):
    def test_a_lower_reply_limit_keeps_workspace_chat_working(self) -> None:
        conversation = self.new_conversation(self.token)
        limits = {"default_reply_tokens": 256, "max_reply_tokens": 512}
        self.assertEqual(self.save(chat_limits=limits).status_code, 200)
        with self.generated() as sent:
            self.assertEqual(self.send(conversation).status_code, 200)
            # A page opened before the change still asks for the old maximum.
            self.assertEqual(self.send(conversation, max_tokens=4096).status_code, 200)
            above = self.send(conversation, max_tokens=4097)
        self.assert_error(above, 400, "INVALID_REQUEST")
        self.assertEqual(sent, [256, 512])

    def test_a_lower_context_limit_trims_history(self) -> None:
        conversation = self.new_conversation(self.token)
        self.assertEqual(self.save(chat_limits={"context_messages": 3}).status_code, 200)
        responses = [self.send(conversation) for _ in range(4)]
        self.assertEqual([item.status_code for item in responses], [200] * 4)
        context = responses[-1].json()["context"]
        self.assertEqual(context["context_messages"], 3)
        self.assertEqual(context["selected_messages"], 3)
        self.assertEqual(context["omitted_messages"], 4)

    def test_a_profile_limit_applies_to_its_user_and_is_shown(self) -> None:
        profile = self.store.create_policy_profile(
            self.admin["id"], "Short replies", limits={"max_reply_tokens": 300}
        )
        self.store.assign_policy_profile(
            self.admin["id"], "user", self.alice["id"], profile["id"]
        )
        alice = self.login("alice")
        shown = self.client.get("/workspace/api/me", headers=self.auth(alice)).json()
        self.assertEqual(shown["chat_limits"]["max_reply_tokens"], 300)
        with self.generated() as sent:
            response = self.send(self.new_conversation(alice), alice)
        self.assertEqual(response.status_code, 200, response.text)
        self.assertEqual(sent, [300])

    def generated(self):
        """Collect the reply length of each generation call."""
        sent: list[int] = []
        real = self.adapters.generate

        def generate(messages, model, max_tokens):
            sent.append(max_tokens)
            return real(messages, model, max_tokens)

        patcher = mock.patch.object(self.adapters, "generate", generate)

        class Recorder:
            def __enter__(self):
                patcher.start()
                return sent

            def __exit__(self, *_exc):
                patcher.stop()

        return Recorder()


class LoginAddressTests(SettingsRouteBase):
    def attempt(self, client, address: str, username: str, password: str) -> int:
        return client.post(
            "/workspace/api/login",
            json={"username": username, "password": password},
            headers={"X-Real-IP": address},
        ).status_code

    def spray(self, client) -> None:
        with mock.patch("nasi_lemak.workspace_http.LOGIN_IP_MAX_FAILURES", 4):
            for index in range(4):
                self.attempt(client, "10.0.0.66", f"nobody{index}", "wrong-password-value")
            self.assertEqual(self.attempt(client, "10.0.0.66", "alice", PASSWORD), 429)
            self.other = self.attempt(client, "10.0.0.5", "alice", PASSWORD)

    def test_users_behind_a_trusted_proxy_are_limited_separately(self) -> None:
        environ = self.env(NASI_LEMAK_TRUST_PROXY_CLIENT_IP="true")
        self.spray(self.make_client(self.make_app(environ=environ)))
        self.assertEqual(self.other, 200)

    def test_an_untrusted_address_header_cannot_dodge_the_limit(self) -> None:
        self.spray(self.make_client(self.make_app()))
        self.assertEqual(self.other, 429)


if __name__ == "__main__":
    unittest.main()
