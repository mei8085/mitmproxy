"""Tests for configurable export redaction (mitmproxy.redact)."""

from __future__ import annotations

import json
from types import SimpleNamespace
from unittest import mock

import pytest

import mitmproxy.ctx as ctx_module
from mitmproxy import io
from mitmproxy import options as options_module
from mitmproxy import redact
from mitmproxy.addons import export as export_addon
from mitmproxy.addons.savehar import SaveHar
from mitmproxy.test import taddons
from mitmproxy.test import tflow
from mitmproxy.test import tutils
from mitmproxy.websocket import Opcode
from mitmproxy.websocket import WebSocketMessage

SECRET = "supersecret-value-xyz"
MARKER = redact.REDACTION_PLACEHOLDER


@pytest.fixture(autouse=True)
def _isolate_ctx_options():
    # mitmproxy.ctx is process-global; restore whatever was there after each
    # test so that this module never leaves redaction enabled for other tests.
    had_options = hasattr(ctx_module, "options")
    old_options = getattr(ctx_module, "options", None)
    yield
    if had_options:
        ctx_module.options = old_options
    else:
        try:
            delattr(ctx_module, "options")
        except AttributeError:
            pass


def make_secret_flow(*, json_body: bool = True) -> tflow.flow.Flow:
    headers = (
        (b"authorization", f"Bearer {SECRET}".encode()),
        (b"proxy-authorization", f"Basic {SECRET}".encode()),
        (b"x-api-key", SECRET.encode()),
        (b"cookie", f"sessionid={SECRET}; theme=dark".encode()),
        (b"content-type", b"application/json"),
    )
    if json_body:
        body = json.dumps(
            {
                "user": "alice",
                "password": SECRET,
                "nested": {"token": SECRET, "keep": "value"},
                "items": [{"api_key": SECRET}, {"ok": True}],
                "plain": "untouched",
            }
        ).encode()
    else:
        headers = (
            (b"authorization", f"Bearer {SECRET}".encode()),
            (b"cookie", f"sessionid={SECRET}; theme=dark".encode()),
            (b"content-type", b"application/x-www-form-urlencoded"),
        )
        body = (f"username=alice&password={SECRET}&token={SECRET}&remember=1").encode()
    ws = tflow.twebsocket()
    ws_msg = WebSocketMessage(
        Opcode.TEXT,
        True,
        json.dumps({"password": SECRET, "ws": 1}).encode(),
        946681210,
    )
    ws.messages.append(ws_msg)
    flow = tflow.tflow(
        req=tutils.treq(
            method=b"POST",
            path=f"/login?user=alice&password={SECRET}&keep=ok".encode(),
            headers=headers,
            content=body,
        ),
        resp=tutils.tresp(
            headers=(
                (b"set-cookie", f"sid={SECRET}; Path=/; HttpOnly".encode()),
                (b"content-type", b"application/json"),
            ),
            content=json.dumps({"access_token": SECRET, "ok": True}).encode(),
        ),
        ws=ws,
    )
    return flow


class TestNormalizeNames:
    def test_none(self):
        assert redact.normalize_names(None) == frozenset()

    def test_string(self):
        assert redact.normalize_names("Password") == frozenset({"password"})

    def test_list_with_commas_and_whitespace(self):
        assert redact.normalize_names(
            [" password , TOKEN ", "api_key,apikey", ""]
        ) == frozenset({"password", "token", "api_key", "apikey"})

    def test_duplicates(self):
        assert redact.normalize_names(["a", "a, a"]) == frozenset({"a"})


class TestConfigFromOptions:
    def test_defaults_when_options_missing(self):
        cfg = redact.config_from_options(SimpleNamespace())
        assert cfg.enabled is False
        assert cfg.param_names == redact.DEFAULT_SENSITIVE_PARAM_NAMES
        assert cfg.header_names == redact.DEFAULT_SENSITIVE_HEADER_NAMES
        assert cfg.placeholder == "[REDACTED]"
        assert cfg.placeholder_bytes == b"[REDACTED]"

    def test_from_namespace(self):
        opts = SimpleNamespace(
            export_redact=True,
            export_redact_param_names=["password, token"],
            export_redact_header_names=["Authorization", "x-api-key"],
        )
        cfg = redact.config_from_options(opts)
        assert cfg.enabled is True
        assert cfg.param_names == frozenset({"password", "token"})
        assert cfg.header_names == frozenset({"authorization", "x-api-key"})

    def test_from_real_options_with_addons(self):
        e = export_addon.Export()
        s = SaveHar()
        with taddons.context(e, s) as tctx:
            tctx.configure(
                e,
                export_redact=True,
                export_redact_param_names=["pw"],
                export_redact_header_names=["x-secret"],
            )
            cfg = redact.config_from_options(tctx.options)
            assert cfg.enabled is True
            assert cfg.param_names == frozenset({"pw"})
            assert cfg.header_names == frozenset({"x-secret"})
            # Both addons registered the same options; the second registration
            # is a no-op due to identical signatures.
            assert tctx.options.export_redact is True
            assert tctx.options.export_redact_param_names == ["pw"]


class TestCurrentRedactor:
    def test_disabled_without_context(self, monkeypatch):
        monkeypatch.delattr(ctx_module, "options", raising=False)
        r = redact.current_redactor()
        assert r.config.enabled is False

    def test_reads_active_options(self):
        e = export_addon.Export()
        with taddons.context(e) as tctx:
            tctx.configure(e, export_redact=True)
            assert redact.current_redactor().config.enabled is True


class TestAddRedactionOptions:
    def test_registers_three_options(self):
        registered = []

        class FakeLoader:
            def add_option(self, name, typespec, default, help, choices=None):
                registered.append((name, typespec, default, help))

        redact.add_redaction_options(FakeLoader())
        assert [r[0] for r in registered] == [
            "export_redact",
            "export_redact_param_names",
            "export_redact_header_names",
        ]
        assert registered[0][1] is bool
        assert registered[0][2] is False
        assert registered[1][2] == list(redact.DEFAULT_SENSITIVE_PARAM_NAMES_TUPLE)
        assert registered[2][2] == list(redact.DEFAULT_SENSITIVE_HEADER_NAMES_TUPLE)
        assert all(r[3] for r in registered)

    def test_options_available_on_plain_options_via_addon_load(self):
        from mitmproxy.addonmanager import Loader

        opts = options_module.Options()
        e = export_addon.Export()
        e.load(Loader(SimpleNamespace(options=opts)))
        assert opts.export_redact is False
        assert "password" in opts.export_redact_param_names
        assert "authorization" in opts.export_redact_header_names

        opts.set("export_redact=true", "export_redact_param_names=password,token")
        assert opts.export_redact is True
        cfg = redact.config_from_options(opts)
        assert cfg.param_names == frozenset({"password", "token"})


class TestPairAndTextHelpers:
    def test_mask_pairs(self):
        masked, changed = redact._mask_pairs(
            [("password", "x"), ("ok", "y")], frozenset({"password"}), "***"
        )
        assert changed is True
        assert masked == [("password", "***"), ("ok", "y")]

    def test_mask_pairs_no_match(self):
        masked, changed = redact._mask_pairs(
            [("a", "b")], frozenset({"password"}), MARKER
        )
        assert changed is False
        assert masked == [("a", "b")]

    def test_redact_json_value_nested(self):
        doc = {
            "Password": "x",
            "nested": {"token": "y"},
            "list": [{"api_key": "z"}],
            "n": 1,
        }
        out, changed = redact.redact_json_value(
            doc, frozenset({"password", "token", "api_key"}), MARKER
        )
        assert changed is True
        assert out["Password"] == MARKER  # case-insensitive
        assert out["nested"]["token"] == MARKER
        assert out["list"][0]["api_key"] == MARKER
        assert out["n"] == 1

    def test_redact_json_value_scalar(self):
        assert redact.redact_json_value(42, frozenset(), MARKER) == (42, False)

    def test_redact_json_text(self):
        text = json.dumps({"password": SECRET, "keep": 1})
        out = redact.redact_json_text(text, frozenset({"password"}), MARKER)
        assert out is not None
        assert SECRET not in out
        assert json.loads(out)["password"] == MARKER

    def test_redact_json_text_no_sensitive(self):
        assert (
            redact.redact_json_text('{"a": 1}', frozenset({"password"}), MARKER) is None
        )

    def test_redact_json_text_invalid(self):
        assert redact.redact_json_text("not json", frozenset(), MARKER) is None
        assert redact.redact_json_text(None, frozenset(), MARKER) is None  # type: ignore[arg-type]

    def test_redact_form_text(self):
        out = redact.redact_form_text(
            f"a=1&password={SECRET}&b=2", frozenset({"password"}), MARKER
        )
        assert out is not None
        assert SECRET not in out
        assert "password=%5BREDACTED%5D" in out

    def test_redact_form_text_no_match(self):
        assert (
            redact.redact_form_text("a=1&b=2", frozenset({"password"}), MARKER) is None
        )

    def test_redact_any_text_dispatches(self):
        assert (
            redact.redact_any_text(
                json.dumps({"token": SECRET}), frozenset({"token"}), MARKER
            )
            is not None
        )
        assert (
            redact.redact_any_text(f"token={SECRET}", frozenset({"token"}), MARKER)
            is not None
        )
        assert (
            redact.redact_any_text("plain text", frozenset({"token"}), MARKER) is None
        )


class TestRedactorFlow:
    def test_disabled_returns_same_flow(self):
        f = make_secret_flow()
        r = redact.Redactor()
        assert r.redact_flow(f) is f

    def test_enabled_non_http_returns_same_flow(self):
        r = redact.Redactor(redact.RedactionConfig(enabled=True))
        tcp = tflow.ttcpflow()
        assert r.redact_flow(tcp) is tcp

    def test_redacts_all_representations_and_keeps_original(self):
        f = make_secret_flow()
        r = redact.Redactor(redact.RedactionConfig(enabled=True))
        rf = r.redact_flow(f)

        assert rf is not f
        assert rf.request is not f.request
        # Connection objects are shared (non-sensitive protocol facts).
        assert rf.server_conn is f.server_conn
        assert rf.client_conn is f.client_conn

        # Original flow is untouched.
        assert SECRET in f.request.pretty_url
        assert f.request.headers["authorization"] == f"Bearer {SECRET}"
        assert SECRET in f.request.get_text()
        assert SECRET in f.response.get_text()
        assert f.request.cookies["sessionid"] == SECRET
        assert f.response.cookies["sid"][0] == SECRET
        assert f.websocket.messages[-1].text  # original ws message intact

        # Redacted copy: every representation is markerized and secret-free.
        assert SECRET not in rf.request.pretty_url
        assert rf.request.headers["authorization"] == MARKER
        assert rf.request.headers["proxy-authorization"] == MARKER
        assert rf.request.headers["x-api-key"] == MARKER
        assert rf.request.headers["cookie"] == f"sessionid={MARKER}; theme=dark"
        assert list(rf.request.query.items(multi=True)) == [
            ("user", "alice"),
            ("password", MARKER),
            ("keep", "ok"),
        ]
        assert [(k, v) for k, v in rf.request.cookies.items(multi=True)] == [
            ("sessionid", MARKER),
            ("theme", "dark"),
        ]
        redacted_req_text = rf.request.get_text()
        assert SECRET not in redacted_req_text
        assert json.loads(redacted_req_text)["password"] == MARKER
        assert json.loads(redacted_req_text)["nested"]["token"] == MARKER
        assert json.loads(redacted_req_text)["items"][0]["api_key"] == MARKER
        assert json.loads(redacted_req_text)["items"][1] == {"ok": True}
        assert json.loads(redacted_req_text)["plain"] == "untouched"

        assert rf.response.headers["set-cookie"].startswith(f"sid={MARKER};")
        sid_value, sid_attrs = list(rf.response.cookies.items(multi=True))[0][1]
        assert sid_value == MARKER
        assert "HttpOnly" in sid_attrs  # attributes preserved
        resp_body = json.loads(rf.response.get_text())
        assert resp_body == {"access_token": MARKER, "ok": True}

        ws_text = rf.websocket.messages[-1].text
        assert SECRET not in ws_text
        assert json.loads(ws_text)["password"] == MARKER
        # Binary websocket messages are left as-is (name-based rules do not apply).
        assert any(not m.is_text for m in rf.websocket.messages)

        # A serialized projection of the redacted copy never contains the secret.
        projection = json.dumps(
            {
                "url": rf.request.pretty_url,
                "headers": [
                    (k.decode(), v.decode("latin1"))
                    for k, v in rf.request.headers.fields
                ],
                "body": rf.request.get_text(),
            }
        )
        assert SECRET not in projection

    def test_custom_config_and_placeholder(self):
        f = make_secret_flow(json_body=False)
        cfg = redact.RedactionConfig(
            enabled=True,
            param_names=frozenset({"password"}),
            header_names=frozenset(),  # no whole-header rules
            placeholder="***",
        )
        rf = redact.Redactor(cfg).redact_flow(f)
        # Authorization header is untouched because header_names is empty.
        assert rf.request.headers["authorization"] == f"Bearer {SECRET}"
        # Only the configured parameter name is masked (decoded views).
        assert rf.request.query["password"] == "***"
        assert rf.request.urlencoded_form["password"] == "***"
        assert rf.request.urlencoded_form["token"] == SECRET

    def test_empty_name_sets_are_noop(self):
        f = make_secret_flow(json_body=False)
        cfg = redact.RedactionConfig(
            enabled=True, param_names=frozenset(), header_names=frozenset()
        )
        rf = redact.Redactor(cfg).redact_flow(f)
        # Copy is still made (enabled), but nothing matches.
        assert rf is not f
        assert rf.request.headers["authorization"] == f"Bearer {SECRET}"
        assert rf.request.query["password"] == SECRET

    def test_form_body_without_sensitive_name_is_unchanged(self):
        flow = tflow.tflow(
            req=tutils.treq(
                method=b"POST",
                path=b"/form",
                headers=((b"content-type", b"application/x-www-form-urlencoded"),),
                content=b"a=1&b=2",
            )
        )
        cfg = redact.RedactionConfig(enabled=True, param_names=frozenset({"password"}))
        rf = redact.Redactor(cfg).redact_flow(flow)
        assert rf.request.get_text() == "a=1&b=2"

    def test_json_body_without_sensitive_key_is_unchanged(self):
        flow = tflow.tflow(
            req=tutils.treq(
                headers=((b"content-type", b"application/json"),),
                content=json.dumps({"a": 1}).encode(),
            )
        )
        cfg = redact.RedactionConfig(enabled=True, param_names=frozenset({"password"}))
        rf = redact.Redactor(cfg).redact_flow(flow)
        assert json.loads(rf.request.get_text()) == {"a": 1}

    def test_body_without_content_is_safe(self):
        flow = tflow.tflow(
            req=tutils.treq(
                headers=((b"content-type", b"application/json"),),
                content=b"{}",
            )
        )
        flow.request.content = None
        cfg = redact.RedactionConfig(enabled=True)
        rf = redact.Redactor(cfg).redact_flow(flow)
        assert rf.request.content is None

    def test_form_body_without_content_is_safe(self):
        request = tutils.treq(
            headers=((b"content-type", b"application/x-www-form-urlencoded"),),
            content=b"a=1",
        )
        request.content = None
        # Must not raise and must leave the (empty) message alone.
        redact.Redactor(redact.RedactionConfig(enabled=True))._redact_form_body(request)
        assert request.raw_content is None

    def test_multipart_form_redaction(self):
        boundary = "----testboundary123"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="password"\r\n'
            "\r\n"
            f"{SECRET}\r\n"
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="note"\r\n'
            "\r\n"
            "hello\r\n"
            f"--{boundary}--\r\n"
        ).encode()
        flow = tflow.tflow(
            req=tutils.treq(
                method=b"POST",
                path=b"/upload",
                headers=(
                    (
                        b"content-type",
                        f"multipart/form-data; boundary={boundary}".encode(),
                    ),
                ),
                content=body,
            )
        )
        cfg = redact.RedactionConfig(enabled=True, param_names=frozenset({"password"}))
        rf = redact.Redactor(cfg).redact_flow(flow)
        assert SECRET not in rf.request.raw_content.decode("latin1")
        assert MARKER.encode() in rf.request.raw_content
        parts = dict(rf.request.multipart_form.items(multi=True))
        assert parts[b"password"] == MARKER.encode()
        assert parts[b"note"] == b"hello"

    def test_multipart_form_without_match_unchanged(self):
        boundary = "bnd"
        body = (
            f"--{boundary}\r\n"
            'Content-Disposition: form-data; name="note"\r\n\r\n'
            "hello\r\n"
            f"--{boundary}--\r\n"
        ).encode()
        flow = tflow.tflow(
            req=tutils.treq(
                headers=(
                    (
                        b"content-type",
                        f"multipart/form-data; boundary={boundary}".encode(),
                    ),
                ),
                content=body,
            )
        )
        cfg = redact.RedactionConfig(enabled=True, param_names=frozenset({"password"}))
        rf = redact.Redactor(cfg).redact_flow(flow)
        assert rf.request.raw_content == flow.request.raw_content

    def test_redact_for_export_explicit_redactor(self):
        f = make_secret_flow()
        disabled = redact.Redactor()
        assert redact.redact_for_export(f, disabled) is f
        enabled = redact.Redactor(redact.RedactionConfig(enabled=True))
        assert redact.redact_for_export(f, enabled) is not f


class TestExportAddonIntegration:
    def test_all_export_formats_redacted_via_options(self, tmp_path):
        f = make_secret_flow()
        e = export_addon.Export()
        with taddons.context(e) as tctx:
            tctx.configure(
                e,
                export_redact=True,
                export_redact_param_names=[
                    "password",
                    "apikey",
                    "sessionid",
                    "sid",
                    "token",
                    "api_key",
                    "access_token",
                ],
                export_redact_header_names=[
                    "authorization",
                    "proxy-authorization",
                    "x-api-key",
                ],
            )

            curl = e.export_str("curl", f)
            httpie = e.export_str("httpie", f)
            raw_request = e.export_str("raw_request", f)
            raw_response = e.export_str("raw_response", f)
            raw_all = e.export_str("raw", f)

            for label, blob in [
                ("curl", curl),
                ("httpie", httpie),
                ("raw_request", raw_request),
                ("raw_response", raw_response),
                ("raw", raw_all),
            ]:
                assert SECRET not in blob, label
                assert MARKER in blob or "%5BREDACTED%5D" in blob, label

            assert "authorization: [REDACTED]" in curl
            assert "password=%5BREDACTED%5D" in curl
            assert "password" in curl  # parameter name (protocol fact) retained
            assert "/login?user=alice" in curl

            out = tmp_path / "export.sh"
            e.file("curl", f, out)
            assert SECRET not in out.read_text()

            with mock.patch("mitmproxy.addons.export.pyperclip.copy") as pc:
                e.clip("curl", f)
                copied = pc.call_args.args[0]
            assert SECRET not in copied

        # The in-memory flow was not modified by any export.
        assert SECRET in f.request.pretty_url
        assert f.request.headers["authorization"] == f"Bearer {SECRET}"

    def test_export_disabled_preserves_original_output(self):
        f = make_secret_flow()
        e = export_addon.Export()
        with taddons.context(e) as tctx:
            tctx.configure(e)
            curl = e.export_str("curl", f)
            assert SECRET in curl
            assert "Bearer " + SECRET in curl

    def test_direct_formatter_functions_honour_active_options(self):
        # The module-level formatters are also used directly (e.g. by tests
        # and scripts); they must apply the same active rules. The built-in
        # default name lists cover every credential location in the fixture.
        f = make_secret_flow()
        e = export_addon.Export()
        with taddons.context(e) as tctx:
            tctx.configure(e, export_redact=True)
            assert SECRET not in export_addon.curl_command(f)
            assert SECRET not in export_addon.httpie_command(f)
            assert SECRET not in export_addon.raw_request(f).decode("latin1")


class TestSaveHarIntegration:
    def test_make_har_redacts_every_section_consistently(self):
        f = make_secret_flow()
        s = SaveHar()
        e = export_addon.Export()
        with taddons.context(s, e) as tctx:
            tctx.configure(
                s,
                export_redact=True,
                export_redact_param_names=[
                    "password",
                    "sessionid",
                    "sid",
                    "token",
                    "api_key",
                    "access_token",
                ],
                export_redact_header_names=[
                    "authorization",
                    "proxy-authorization",
                    "x-api-key",
                ],
            )
            har = s.make_har([f])

        entries = har["log"]["entries"]
        assert len(entries) == 1
        entry = entries[0]
        har_text = json.dumps(har)
        assert SECRET not in har_text

        req = entry["request"]
        assert req["method"] == "POST"
        assert req["url"].startswith("http://address:22/login?")
        assert "password=%5BREDACTED%5D" in req["url"]
        assert ("password", MARKER) in [
            (q["name"], q["value"]) for q in req["queryString"]
        ]
        assert ("user", "alice") in [
            (q["name"], q["value"]) for q in req["queryString"]
        ]

        header_map = {h["name"].lower(): h["value"] for h in req["headers"]}
        assert header_map["authorization"] == MARKER
        assert header_map["proxy-authorization"] == MARKER
        assert header_map["x-api-key"] == MARKER
        assert header_map["cookie"] == f"sessionid={MARKER}; theme=dark"
        assert ("sessionid", MARKER) in [
            (c["name"], c["value"]) for c in req["cookies"]
        ]
        assert ("theme", "dark") in [(c["name"], c["value"]) for c in req["cookies"]]

        post = req["postData"]
        assert json.loads(post["text"])["password"] == MARKER
        assert json.loads(post["text"])["nested"]["token"] == MARKER
        assert post["mimeType"] == "application/json"

        resp = entry["response"]
        assert resp["status"] == 200
        assert ("sid", MARKER) in [(c["name"], c["value"]) for c in resp["cookies"]]
        assert json.loads(resp["content"]["text"]) == {
            "access_token": MARKER,
            "ok": True,
        }

        # Non-sensitive protocol facts are retained.
        assert entry["timings"]["send"] is not None
        assert entry["startedDateTime"]
        assert entry["response"]["statusText"] == "OK"

    def test_export_har_writes_redacted_file(self, tmp_path):
        f = make_secret_flow()
        s = SaveHar()
        e = export_addon.Export()
        har_path = tmp_path / "archive.har"
        with taddons.context(s, e) as tctx:
            tctx.configure(s, export_redact=True)
            s.export_har([f], str(har_path))
        on_disk = json.loads(har_path.read_text())
        assert SECRET not in json.dumps(on_disk)

    def test_hardump_stdout_uses_redaction(self, capsys):
        f = make_secret_flow()
        s = SaveHar()
        e = export_addon.Export()
        with taddons.context(s, e) as tctx:
            tctx.configure(s, hardump="-", export_redact=True)
            s.response(f)
            # Websocket flows are persisted on websocket_end, not response.
            s.websocket_end(f)
            s.done()
        out = json.loads(capsys.readouterr().out)
        assert SECRET not in json.dumps(out)
        assert out["log"]["entries"][0]["request"]["headers"]

    def test_har_disabled_by_default_keeps_secrets(self):
        f = make_secret_flow()
        # Direct usage without any options context (like the golden-file tests).
        har = SaveHar().make_har([f])
        assert SECRET in json.dumps(har)

        # And with a configured context but redaction left at its default.
        s = SaveHar()
        e = export_addon.Export()
        with taddons.context(s, e) as tctx:
            tctx.configure(s)
            har = s.make_har([f])
        assert SECRET in json.dumps(har)

    def test_non_http_flows_skipped_with_redaction(self):
        s = SaveHar()
        e = export_addon.Export()
        with taddons.context(s, e) as tctx:
            tctx.configure(e, export_redact=True)
            har = s.make_har([tflow.ttcpflow(), tflow.tudpflow()])
        assert har["log"]["entries"] == []


class TestOriginalTrafficPreservedForReplay:
    def test_native_save_and_reload_still_contain_secret(self, tmp_path):
        f = make_secret_flow()
        e = export_addon.Export()
        s = SaveHar()
        with taddons.context(e, s) as tctx:
            tctx.configure(e, export_redact=True)
            # Run every redacting export entry point.
            e.export_str("curl", f)
            e.export_str("raw", f)
            s.make_har([f])

        # The native mitmproxy archive (the replay-ready format) is written
        # straight from the untouched in-memory flow.
        mitm_path = tmp_path / "flows.mitm"
        with open(mitm_path, "wb") as fp:
            writer = io.FlowWriter(fp)
            writer.add(f)

        raw_archive = mitm_path.read_bytes()
        assert SECRET.encode() in raw_archive

        with open(mitm_path, "rb") as fp:
            reloaded = list(io.FlowReader(fp).stream())
        assert len(reloaded) == 1
        rf = reloaded[0]
        assert rf.request.headers["authorization"] == f"Bearer {SECRET}"
        assert SECRET in rf.request.get_text()
        assert SECRET in rf.response.get_text()

        # The live flow object itself is still fully usable.
        assert f.request.get_text() == json.dumps(
            {
                "user": "alice",
                "password": SECRET,
                "nested": {"token": SECRET, "keep": "value"},
                "items": [{"api_key": SECRET}, {"ok": True}],
                "plain": "untouched",
            }
        )
