"""
Configurable redaction of sensitive data for exported artifacts.

The security workflow behind this module is:

* Traffic is archived for investigation as HAR files and as request exports
  (``curl``, ``httpie`` and raw HTTP messages) via the ``export`` addon.
* Credentials and sensitive parameters appear in *multiple* representations
  of the same request: the URL query, HTTP headers (``Authorization``,
  ``Cookie``, ...), the derived cookie/query/form views, URL-encoded and
  JSON bodies and even WebSocket frames.
* Every export entry point therefore goes through :class:`Redactor`, which
  applies one configured set of rules to a **copy** of the flow. All derived
  representations are then generated from that same redacted copy, so the
  redacted duplicates stay consistent with each other.
* The original flow object is never mutated. Native mitmproxy flow saves
  (``save.file`` / ``save_stream_file``) and flow replay continue to use the
  untouched in-memory traffic.

Redaction is disabled by default (``export_redact = false``), in which case
:meth:`Redactor.redact_flow` returns the flow unchanged and all export
behaviour is identical to previous mitmproxy versions.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

from mitmproxy import ctx
from mitmproxy import flow
from mitmproxy import http
from mitmproxy.net.http import url as http_url

#: Marker used for every redacted value. It is the same for all locations so
#: that duplicate representations of one secret are visibly consistent.
REDACTION_PLACEHOLDER = "[REDACTED]"
PLACEHOLDER_BYTES = REDACTION_PLACEHOLDER.encode("ascii")

#: Options consumed by this module. They are registered by the ``Export`` and
#: ``SaveHar`` addons so that either export entry point can be configured
#: independently in tests and custom addon setups.
OPTION_ENABLED = "export_redact"
OPTION_PARAM_NAMES = "export_redact_param_names"
OPTION_HEADER_NAMES = "export_redact_header_names"

#: Header names whose *entire* value is a credential and must always be
#: replaced. Additional names can be configured via
#: ``export_redact_header_names`` (which replaces this list). The tuple keeps
#: a stable order for generated option documentation/default state; the
#: frozenset is used for matching.
DEFAULT_SENSITIVE_HEADER_NAMES_TUPLE: tuple[str, ...] = (
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
    "x-aws-security-token",
)
DEFAULT_SENSITIVE_HEADER_NAMES: frozenset[str] = frozenset(
    DEFAULT_SENSITIVE_HEADER_NAMES_TUPLE
)

#: Names of query parameters, form fields, cookies and JSON object keys whose
#: values are considered sensitive. Matching is case-insensitive and exact
#: (after lower-casing). The list is fully replaceable through
#: ``export_redact_param_names``. The tuple keeps a stable order for generated
#: option documentation/default state; the frozenset is used for matching.
DEFAULT_SENSITIVE_PARAM_NAMES_TUPLE: tuple[str, ...] = (
    # Authentication / credential parameters
    "auth",
    "authorization",
    "credential",
    "credentials",
    "password",
    "passwd",
    "pwd",
    "pass",
    "old_password",
    "new_password",
    "confirm_password",
    "password_confirmation",
    "secret",
    "client_secret",
    "app_secret",
    "secret_key",
    "secretkey",
    "secret_access_key",
    "secret-access-key",
    "api_secret",
    "api-secret",
    "apisecret",
    "private_key",
    "privatekey",
    # Tokens
    "token",
    "access_token",
    "access-token",
    "accesstoken",
    "refresh_token",
    "refresh-token",
    "refreshtoken",
    "id_token",
    "id-token",
    "idtoken",
    "auth_token",
    "auth-token",
    "authtoken",
    "csrf_token",
    "csrf-token",
    "csrftoken",
    "csrf",
    "xsrf_token",
    "xsrf-token",
    "x-csrf-token",
    "x-xsrf-token",
    # API keys / one-time codes
    "api_key",
    "api-key",
    "apikey",
    "otp",
    "otp_code",
    "otpcode",
    "verification_code",
    "verify_code",
    "sms_code",
    "pin",
    # Common session cookie names
    "session",
    "sessionid",
    "session_id",
    "session-id",
    "sid",
    "jsessionid",
    "phpsessid",
    "laravel_session",
    "asp.net_sessionid",
    "connect.sid",
)
DEFAULT_SENSITIVE_PARAM_NAMES: frozenset[str] = frozenset(
    DEFAULT_SENSITIVE_PARAM_NAMES_TUPLE
)


def normalize_names(names: Iterable[str] | str | None) -> frozenset[str]:
    """
    Normalize a configured list of names.

    Each entry may itself contain comma-separated names (this makes
    ``--set export_redact_param_names=password,token`` work as expected).
    Names are stripped and matched case-insensitively.
    """
    if names is None:
        return frozenset()
    if isinstance(names, str):
        names = [names]
    normalized: set[str] = set()
    for name in names:
        for part in str(name).split(","):
            part = part.strip().lower()
            if part:
                normalized.add(part)
    return frozenset(normalized)


@dataclass(frozen=True)
class RedactionConfig:
    """Static redaction rules used by a :class:`Redactor`."""

    enabled: bool = False
    param_names: frozenset[str] = DEFAULT_SENSITIVE_PARAM_NAMES
    header_names: frozenset[str] = DEFAULT_SENSITIVE_HEADER_NAMES
    placeholder: str = REDACTION_PLACEHOLDER

    @property
    def placeholder_bytes(self) -> bytes:
        return self.placeholder.encode("ascii", "surrogateescape")


def config_from_options(options: Any) -> RedactionConfig:
    """
    Build a :class:`RedactionConfig` from a mitmproxy ``Options`` object.

    Missing options (for example when an addon test only registers a subset
    of the options) fall back to the safe default of *disabled* redaction.
    """
    enabled = bool(getattr(options, OPTION_ENABLED, False))
    param_names = normalize_names(
        getattr(options, OPTION_PARAM_NAMES, DEFAULT_SENSITIVE_PARAM_NAMES)
    )
    header_names = normalize_names(
        getattr(options, OPTION_HEADER_NAMES, DEFAULT_SENSITIVE_HEADER_NAMES)
    )
    return RedactionConfig(
        enabled=enabled,
        param_names=param_names,
        header_names=header_names,
    )


def current_redactor() -> Redactor:
    """
    Return a redactor configured from the active mitmproxy options context.

    Outside of a running master / ``taddons.context`` there is no options
    context; in that case a disabled redactor is returned so that direct
    formatter calls keep their historical behaviour.
    """
    try:
        options = ctx.options
    except AttributeError:
        return Redactor()
    return Redactor(config_from_options(options))


def add_redaction_options(loader: Any) -> None:
    """Register the shared export-redaction options on an addon loader.

    The options are owned by both the ``Export`` and ``SaveHar`` addons, which
    are both part of the default addon set. Registration is therefore a
    no-op once the options already exist on the active options object.
    """
    options = getattr(getattr(loader, "master", None), "options", None)
    if options is not None and OPTION_ENABLED in options:
        return
    loader.add_option(
        OPTION_ENABLED,
        bool,
        False,
        """
        Redact credentials and sensitive parameters when exporting flows.

        When enabled, HAR exports (the `save.har` command and the `hardump`
        option) and the request export formats (the `export` command: curl,
        httpie, raw, raw_request and raw_response) are generated from a
        redacted copy of each flow. Configured parameter and header names
        are replaced with a fixed marker in every representation (URL query,
        headers, cookies, queryString/postData views, form and JSON bodies
        and WebSocket text frames), so duplicates and derived views stay
        consistent. Non-sensitive protocol facts (method, status, paths,
        timing, ...) are preserved.

        The in-memory flows are never modified: native mitmproxy saves
        (`save.file`, `save_stream_file`) and flow replay still use the
        original traffic. Disabled by default, which preserves the original
        export behaviour.
        """,
    )
    loader.add_option(
        OPTION_PARAM_NAMES,
        Sequence[str],
        list(DEFAULT_SENSITIVE_PARAM_NAMES_TUPLE),
        """
        Case-insensitive names of query parameters, URL-encoded/multipart
        form fields, cookies and JSON object keys whose values are redacted
        when `export_redact` is enabled. This list replaces the built-in
        defaults. Entries may be comma-separated and the option may be passed
        multiple times (CLI flag `--export-redact-param-names`).
        """,
    )
    loader.add_option(
        OPTION_HEADER_NAMES,
        Sequence[str],
        list(DEFAULT_SENSITIVE_HEADER_NAMES_TUPLE),
        """
        Case-insensitive HTTP header names whose complete values are redacted
        when `export_redact` is enabled (for example `authorization`). This
        list replaces the built-in defaults. Entries may be comma-separated
        and the option may be passed multiple times (CLI flag
        `--export-redact-header-names`).
        Cookie and Set-Cookie headers are redacted per cookie name using
        `export_redact_param_names`; add `cookie`/`set-cookie` here to
        redact the whole header value instead.
        """,
    )


def _mask_pairs(
    pairs: Iterable[tuple[str, str]],
    names: frozenset[str],
    placeholder: str,
) -> tuple[list[tuple[str, str]], bool]:
    """Mask values of pairs whose (lower-cased) name is in ``names``."""
    result: list[tuple[str, str]] = []
    changed = False
    for name, value in pairs:
        if name.lower() in names:
            result.append((name, placeholder))
            changed = True
        else:
            result.append((name, value))
    return result, changed


def redact_json_value(
    value: Any, names: frozenset[str], placeholder: str
) -> tuple[Any, bool]:
    """Recursively redact sensitive keys in a parsed JSON document."""
    if isinstance(value, dict):
        result: dict[str, Any] = {}
        changed = False
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in names:
                result[key] = placeholder
                changed = True
            else:
                redacted_item, item_changed = redact_json_value(
                    item, names, placeholder
                )
                result[key] = redacted_item
                changed = changed or item_changed
        return result, changed
    if isinstance(value, list):
        result_list: list[Any] = []
        changed = False
        for item in value:
            redacted_item, item_changed = redact_json_value(item, names, placeholder)
            result_list.append(redacted_item)
            changed = changed or item_changed
        return result_list, changed
    return value, False


def redact_json_text(text: str, names: frozenset[str], placeholder: str) -> str | None:
    """
    Return the JSON text with sensitive keys redacted, or ``None`` if the
    text is not JSON or contains no sensitive key.
    """
    try:
        document = json.loads(text)
    except (ValueError, TypeError):
        return None
    redacted, changed = redact_json_value(document, names, placeholder)
    if not changed:
        return None
    return json.dumps(redacted, ensure_ascii=False)


def redact_form_text(text: str, names: frozenset[str], placeholder: str) -> str | None:
    """
    Return a URL-encoded form text with sensitive fields redacted, or
    ``None`` if no sensitive field is present.
    """
    pairs = http_url.decode(text)
    redacted, changed = _mask_pairs(pairs, names, placeholder)
    if not changed:
        return None
    return http_url.encode(redacted)


def redact_any_text(text: str, names: frozenset[str], placeholder: str) -> str | None:
    """Redact a free-form text payload: try JSON first, then form encoding."""
    redacted = redact_json_text(text, names, placeholder)
    if redacted is not None:
        return redacted
    return redact_form_text(text, names, placeholder)


class Redactor:
    """
    Apply :class:`RedactionConfig` rules to flows.

    The redactor is stateless apart from its config and never mutates the
    flows passed to :meth:`redact_flow` when redaction is enabled: it returns
    a deep copy.
    """

    def __init__(self, config: RedactionConfig | None = None) -> None:
        self.config = config or RedactionConfig()

    def redact_flow(self, f: flow.Flow) -> flow.Flow:
        """
        Return a redacted copy of ``f`` when redaction is enabled and ``f``
        is an HTTP flow; otherwise return ``f`` unchanged.
        """
        if not self.config.enabled or not isinstance(f, http.HTTPFlow):
            return f
        redacted = f.copy()
        assert isinstance(redacted, http.HTTPFlow)
        # Redaction only touches message contents. Keep the original
        # connection objects (addresses, timing/TLS metadata) so that
        # protocol facts and the HAR writer's per-connection bookkeeping
        # (identity-based `servers_seen`) behave exactly as without redaction.
        # Export code only reads these objects.
        redacted.client_conn = f.client_conn
        redacted.server_conn = f.server_conn
        self._redact_request(redacted.request)
        if redacted.response is not None:
            self._redact_response(redacted.response)
        if redacted.websocket is not None:
            self._redact_websocket(redacted.websocket)
        return redacted

    def _redact_header_fields(self, message: http.Message) -> None:
        """Replace complete values of configured sensitive header names."""
        names = self.config.header_names
        if not names:
            return
        fields = message.headers.fields
        new_fields: list[tuple[bytes, bytes]] = []
        changed = False
        for name, value in fields:
            if name.decode("ascii", "surrogateescape").lower() in names:
                new_fields.append((name, self.config.placeholder_bytes))
                changed = True
            else:
                new_fields.append((name, value))
        if changed:
            message.headers.fields = tuple(new_fields)

    def _redact_query(self, request: http.Request) -> None:
        pairs = list(request.query.items(multi=True))
        redacted, changed = _mask_pairs(
            pairs, self.config.param_names, self.config.placeholder
        )
        if changed:
            request.query = redacted

    def _redact_request_cookies(self, request: http.Request) -> None:
        pairs = list(request.cookies.items(multi=True))
        redacted, changed = _mask_pairs(
            pairs, self.config.param_names, self.config.placeholder
        )
        if changed:
            request.cookies = redacted

    def _redact_response_cookies(self, response: http.Response) -> None:
        cookies = list(response.cookies.items(multi=True))
        redacted: list[tuple[str, tuple[str, Any]]] = []
        changed = False
        for name, (value, attrs) in cookies:
            if name.lower() in self.config.param_names:
                redacted.append((name, (self.config.placeholder, attrs)))
                changed = True
            else:
                redacted.append((name, (value, attrs)))
        if changed:
            response.cookies = redacted

    def _redact_form_body(self, message: http.Message) -> None:
        content_type = message.headers.get("content-type", "").lower()
        if "application/x-www-form-urlencoded" not in content_type:
            return
        text = message.get_text(strict=False)
        if text is None:
            return
        redacted_text = redact_form_text(
            text, self.config.param_names, self.config.placeholder
        )
        if redacted_text is not None:
            # Assigning through ``text`` keeps the original content-type and
            # re-applies content-encoding / content-length on the copy.
            message.text = redacted_text

    def _redact_multipart_form(self, request: http.Request) -> None:
        content_type = request.headers.get("content-type", "").lower()
        if "multipart/form-data" not in content_type:
            return
        parts = list(request.multipart_form.items(multi=True))
        redacted_parts: list[tuple[bytes, bytes]] = []
        changed = False
        placeholder = self.config.placeholder_bytes
        for name, value in parts:
            if name.decode("ascii", "surrogateescape").lower() in (
                self.config.param_names
            ):
                redacted_parts.append((name, placeholder))
                changed = True
            else:
                redacted_parts.append((name, value))
        if changed:
            request.multipart_form = redacted_parts

    def _redact_json_body(self, message: http.Message) -> None:
        content_type = message.headers.get("content-type", "").lower()
        if "json" not in content_type:
            return
        text = message.get_text(strict=False)
        if text is None:
            return
        redacted_text = redact_json_text(
            text, self.config.param_names, self.config.placeholder
        )
        if redacted_text is not None:
            message.text = redacted_text

    def _redact_text_body(self, message: http.Message) -> None:
        self._redact_json_body(message)
        self._redact_form_body(message)

    def _redact_request(self, request: http.Request) -> None:
        # Whole-header credential rules first ...
        self._redact_header_fields(request)
        # ... then the parameter-name rules over every derived representation.
        self._redact_query(request)
        self._redact_request_cookies(request)
        self._redact_form_body(request)
        self._redact_multipart_form(request)
        self._redact_json_body(request)

    def _redact_response(self, response: http.Response) -> None:
        self._redact_header_fields(response)
        self._redact_response_cookies(response)
        self._redact_text_body(response)

    def _redact_websocket(self, websocket: http.WebSocketData) -> None:
        for message in websocket.messages:
            if not message.is_text:
                continue
            redacted = redact_any_text(
                message.text, self.config.param_names, self.config.placeholder
            )
            if redacted is not None:
                message.text = redacted


def redact_for_export(f: flow.Flow, redactor: Redactor | None = None) -> flow.Flow:
    """
    Apply the active export-redaction rules to ``f``.

    This is the single entry point used by all export formatters and the HAR
    writer. When no explicit redactor is given, the redactor is configured
    from the active mitmproxy options.
    """
    return (redactor or current_redactor()).redact_flow(f)


__all__ = [
    "REDACTION_PLACEHOLDER",
    "PLACEHOLDER_BYTES",
    "OPTION_ENABLED",
    "OPTION_PARAM_NAMES",
    "OPTION_HEADER_NAMES",
    "DEFAULT_SENSITIVE_HEADER_NAMES",
    "DEFAULT_SENSITIVE_HEADER_NAMES_TUPLE",
    "DEFAULT_SENSITIVE_PARAM_NAMES",
    "DEFAULT_SENSITIVE_PARAM_NAMES_TUPLE",
    "RedactionConfig",
    "Redactor",
    "add_redaction_options",
    "config_from_options",
    "current_redactor",
    "normalize_names",
    "redact_for_export",
    "redact_form_text",
    "redact_json_text",
    "redact_json_value",
    "redact_any_text",
]
