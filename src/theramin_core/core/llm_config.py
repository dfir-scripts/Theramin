"""
llm_config.py
=============
The LLMs the Ask panel can use (case_ask.py): named profiles from a TOML
file, or one profile from environment variables (THERAMIN_LLM_*). Read by
th_case_query.py (--llm-profile picks one).

The file: THERAMIN_LLM_CONFIG, else ~/.config/theramin/llm.toml.

    default = "local"

    [profile.local]
    provider = "openai"                  # any OpenAI-compatible chat API with tools: Ollama, vLLM, LM Studio, llama.cpp
    url = "http://127.0.0.1:11434/v1"
    model = "qwen3:8b"
    private = true                       # a server you control: no per-case permission asked

    [profile.claude]
    provider = "anthropic"               # the Claude API
    model = "claude-opus-5-5"
    api_key_env = "ANTHROPIC_API_KEY"    # the variable holding the key; keys never go in this file

Other keys: reasoning (openai: a thinking model's reasoning_effort), steps
(rounds of tool calls a question, default 25), timeout (seconds a request),
kind (which of PRESETS the case summary's LLM settings made it from).

The default profile is the case server's shared LLM. theramin's menu (option
5, then a: th_llm_config.py, main() below) sets or removes it -- the file is
rewritten whole, so comments in it are not kept -- and a key typed there goes
into the keys file beside it (llm_keys.env, or THERAMIN_LLM_KEYS): KEY=VALUE
lines, mode 0600, read into the environment by apply_keys(). The profile names
the variable. There is no default unless the file (or THERAMIN_LLM_PROFILE)
names one: one profile alone isn't made the default. The case server reads the
file again when it changes. Each analyst may instead choose Ollama on their own
PC (load_mine, below), from the case summary's Ask page.

From the environment: THERAMIN_LLM_PROVIDER, THERAMIN_LLM_MODEL,
THERAMIN_LLM_URL, THERAMIN_LLM_API_KEY_ENV, THERAMIN_LLM_PRIVATE,
THERAMIN_LLM_REASONING make a profile named "env". THERAMIN_LLM_PROFILE
picks the default.

A provider whose case data leaves this machine for a server not marked
private needs each case's permission first (case_consent()).
"""
from __future__ import annotations

import json
import os
import time
import tomllib
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

PROVIDERS = ("anthropic", "openai")
KEYS = {"provider", "model", "url", "api_key_env", "private", "reasoning", "steps", "timeout", "kind"}
# The servers the case summary's LLM settings offer: an OpenAI-compatible chat API with tools (Ollama, LM Studio,
# vLLM, at their usual local addresses) or the Claude API.
PRESETS = {
    "ollama": {"label": "Ollama", "provider": "openai", "url": "http://127.0.0.1:11434/v1", "model": ""},
    "lmstudio": {"label": "LM Studio", "provider": "openai", "url": "http://127.0.0.1:1234/v1", "model": ""},
    "vllm": {"label": "vLLM", "provider": "openai", "url": "http://127.0.0.1:8000/v1", "model": ""},
    "claude": {"label": "Claude (Anthropic API)", "provider": "anthropic", "url": None, "model": "claude-opus-5-5"},
}
CLAUDE_MODELS = ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-1"]
_NAME = __import__("re").compile(r"[A-Za-z0-9_-]{1,40}")
CONSENT_FILE = "llm_consent.json"
DEFAULT_STEPS = 25


class LLMConfigError(ValueError):
    pass


def default_path(environ=os.environ) -> Path:
    return Path(environ.get("THERAMIN_LLM_CONFIG") or os.path.expanduser("~/.config/theramin/llm.toml"))


def _loopback(url: str) -> bool:
    from theramin_core.core.case_ask import is_loopback_url
    return is_loopback_url(url)


@dataclass(frozen=True)
class Profile:
    name: str
    provider: str
    model: str
    url: Optional[str] = None
    api_key_env: Optional[str] = None
    private: bool = False
    reasoning: Optional[str] = None
    steps: int = DEFAULT_STEPS
    timeout: float = 900
    kind: Optional[str] = None

    @property
    def sends_off_machine(self) -> bool:
        return self.provider == "anthropic" or not _loopback(self.url or "")

    @property
    def needs_consent(self) -> bool:
        """Case data leaves this machine for a server the configuration doesn't call its own."""
        return self.sends_off_machine and not self.private

    @property
    def endpoint(self) -> str:
        """What a case's permission is given to: the provider and its server (not the model)."""
        if self.provider == "anthropic":
            return "anthropic:" + (self.url or "https://api.anthropic.com")
        return "openai:" + (self.url or "").rstrip("/")

    def key_env(self) -> Optional[str]:
        return self.api_key_env or ("ANTHROPIC_API_KEY" if self.provider == "anthropic" else None)

    def describe(self) -> dict:
        """The profile without secrets: whether its key variable is set, never its value."""
        env = self.key_env()
        return {"name": self.name, "kind": self.kind, "provider": self.provider, "model": self.model, "url": self.url,
                "api_key_env": env, "api_key_set": bool(env and os.environ.get(env)), "private": self.private,
                "sends_off_machine": self.sends_off_machine, "needs_consent": self.needs_consent,
                "endpoint": self.endpoint, "steps": self.steps}

    def build(self):
        """A new provider object (one per case: Asker gives it that case's tools)."""
        from theramin_core.core import case_ask
        try:
            if self.provider == "anthropic":
                p = case_ask.AnthropicProvider(self.model, api_key_env=self.api_key_env, base_url=self.url)
            else:
                p = case_ask.OpenAIProvider(self.model, self.url or case_ask.DEFAULT_OPENAI_URL, self.api_key_env,
                                            timeout=self.timeout, reasoning=self.reasoning)
        except case_ask.AskError as exc:
            raise LLMConfigError(f"{self.name}: {exc}") from exc
        p.private = self.private
        p.profile = self.name
        return p


@dataclass
class Config:
    profiles: dict[str, Profile] = field(default_factory=dict)
    default: Optional[str] = None
    source: Optional[str] = None
    problems: list[str] = field(default_factory=list)

    def get(self, name: Optional[str] = None) -> Profile:
        name = name or self.default
        if not name:
            raise LLMConfigError("No LLM configured: " + (f"no default profile in {self.source}" if self.source else
                                 f"create {default_path()} or set THERAMIN_LLM_PROVIDER"))
        if name not in self.profiles:
            raise LLMConfigError(f"No LLM profile {name!r}" + (f" (have: {', '.join(self.profiles)})" if self.profiles else ""))
        return self.profiles[name]

    def describe(self) -> dict:
        return {"source": self.source, "default": self.default, "problems": self.problems,
                "profiles": [p.describe() for p in self.profiles.values()]}


def _profile(name: str, d: dict, problems: list[str], where: str) -> Optional[Profile]:
    unknown = set(d) - KEYS
    if unknown:
        problems.append(f"{where}: unknown key(s) {', '.join(sorted(unknown))} (known: {', '.join(sorted(KEYS))})")
    provider = str(d.get("provider") or "").lower()
    if provider not in PROVIDERS:
        problems.append(f"{where}: provider must be one of {', '.join(PROVIDERS)}, not {d.get('provider')!r}")
        return None
    model = d.get("model") or ("claude-opus-5-5" if provider == "anthropic" else None)
    if not model:
        problems.append(f"{where}: an openai profile needs model (the model's name on that server)")
        return None
    try:
        steps = max(1, int(d.get("steps") or DEFAULT_STEPS))
        timeout = float(d.get("timeout") or 900)
    except (TypeError, ValueError):
        problems.append(f"{where}: steps and timeout must be numbers")
        return None
    private = d.get("private", False)
    if isinstance(private, str):
        private = private.strip().lower() in ("1", "true", "yes")
    return Profile(name, provider, str(model), d.get("url") or None, d.get("api_key_env") or None, bool(private),
                   d.get("reasoning") or None, steps, timeout, d.get("kind") or None)


def load(environ=os.environ, path: Optional[Path] = None) -> Config:
    """The profiles: the file's, then the environment's "env" profile. Problems are listed, not raised."""
    cfg = Config()
    path = path or default_path(environ)
    if path.is_file():
        cfg.source = str(path)
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (OSError, tomllib.TOMLDecodeError) as exc:
            cfg.problems.append(f"{path}: {exc}")
            data = {}
        for name, d in (data.get("profile") or {}).items():
            if isinstance(d, dict):
                p = _profile(name, d, cfg.problems, f"{path} [profile.{name}]")
                if p:
                    cfg.profiles[name] = p
        extra = set(data) - {"default", "profile"}
        if extra:
            cfg.problems.append(f"{path}: unknown key(s) {', '.join(sorted(extra))}")
        cfg.default = data.get("default") or None
    if environ.get("THERAMIN_LLM_PROVIDER"):
        d = {k: environ.get(f"THERAMIN_LLM_{k.upper()}") for k in KEYS if environ.get(f"THERAMIN_LLM_{k.upper()}")}
        p = _profile("env", d, cfg.problems, "THERAMIN_LLM_*")
        if p:
            cfg.profiles["env"] = p
            cfg.source = cfg.source or "environment"
            cfg.default = cfg.default or "env"
    cfg.default = environ.get("THERAMIN_LLM_PROFILE") or cfg.default
    if cfg.default and cfg.default not in cfg.profiles:
        cfg.problems.append(f"default profile {cfg.default!r} is not defined")
    return cfg


# ---- written by the case summary's LLM settings ----

def keys_path(environ=os.environ) -> Path:
    return Path(environ.get("THERAMIN_LLM_KEYS") or default_path(environ).with_name("llm_keys.env"))


def _read_keys(path: Path) -> dict[str, str]:
    out = {}
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return out
    for line in lines:
        k, sep, v = line.strip().partition("=")
        if sep and k and not k.startswith("#"):
            out[k.strip()] = v.strip()
    return out


_APPLIED: dict[str, str] = {}   # what apply_keys put into os.environ: replaced when the keys file changes


def apply_keys(environ=os.environ, path: Optional[Path] = None) -> list[str]:
    """The keys file's variables into the environment, where not already set (or set from the file before: a key
    changed in the menu replaces it); the names set."""
    done = []
    keys = _read_keys(path or keys_path(environ))
    mine = _APPLIED if environ is os.environ else {}
    for k, v in keys.items():
        if v and (not environ.get(k) or (k in mine and environ.get(k) == mine[k] != v)):
            environ[k] = mine[k] = v
            done.append(k)
    for k in [k for k in mine if k not in keys]:   # removed from the file
        if environ.get(k) == mine.pop(k):
            environ.pop(k, None)
    return done


def _write_private(path: Path, text: str) -> None:
    """Written as a new file only its owner can read, then renamed over the old one."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, path)


def _toml_value(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return repr(v)
    return json.dumps(str(v))  # a TOML basic string: JSON's escapes are TOML's


def _write_config(path: Path, data: dict) -> None:
    lines = ["# The Ask panel's LLMs (llm_config.py). Written by the case summary's LLM settings: edits are kept,",
             "# comments are not. API keys are never here: see llm_keys.env beside it.", ""]
    if data.get("default"):
        lines += [f"default = {_toml_value(data['default'])}", ""]
    for name, prof in (data.get("profile") or {}).items():
        lines.append(f"[profile.{name}]")
        lines += [f"{k} = {_toml_value(v)}" for k, v in prof.items() if v is not None and v != ""]
        lines.append("")
    _write_private(path, "\n".join(lines))


def _raw(path: Path) -> dict:
    try:
        return tomllib.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return {}
    except (OSError, tomllib.TOMLDecodeError) as exc:
        raise LLMConfigError(f"{path}: {exc} -- fix or remove it before saving here") from exc


def save_profile(name: str, fields: dict, api_key: Optional[str] = None, make_default: bool = False,
                 environ=os.environ, path: Optional[Path] = None) -> Profile:
    """Adds or replaces profile `name` (fields: KEYS); api_key goes to the keys file under the profile's variable
    (THERAMIN_LLM_KEY_<NAME> unless api_key_env names one) and into the environment, never into the profile."""
    if not _NAME.fullmatch(name or ""):
        raise LLMConfigError("name: 1-40 letters, digits, - and _")
    fields = {k: v for k, v in fields.items() if k in KEYS and v not in (None, "")}
    if api_key:
        fields["api_key_env"] = fields.get("api_key_env") or f"THERAMIN_LLM_KEY_{name.upper().replace('-', '_')}"
    problems: list[str] = []
    profile = _profile(name, fields, problems, f"profile {name}")
    if profile is None or problems:
        raise LLMConfigError("; ".join(problems) or "not a valid profile")
    fields["model"] = profile.model  # Claude's default model, written down rather than implied
    if fields.get("url"):
        fields["url"] = normal_url(fields["url"], fields.get("kind"))
    path = path or default_path(environ)
    data = _raw(path)
    data.setdefault("profile", {})[name] = fields
    if make_default:
        data["default"] = name
    _write_config(path, data)
    if api_key:
        kp = keys_path(environ)
        keys = _read_keys(kp)
        keys[fields["api_key_env"]] = api_key.strip()
        _write_private(kp, "# API keys for llm.toml's profiles (llm_config.py): KEY=VALUE, this file's owner only\n"
                       + "".join(f"{k}={v}\n" for k, v in keys.items()))
        environ[fields["api_key_env"]] = api_key.strip()
        if environ is os.environ:
            _APPLIED[fields["api_key_env"]] = api_key.strip()   # as if read from the file: replaced when it changes
    return profile


def set_default(name: str, environ=os.environ, path: Optional[Path] = None) -> None:
    """Profile `name` becomes the default: the shared LLM every case starts on."""
    path = path or default_path(environ)
    data = _raw(path)
    if name not in (data.get("profile") or {}):
        raise LLMConfigError(f"No LLM profile {name!r}")
    data["default"] = name
    _write_config(path, data)


def delete_profile(name: str, environ=os.environ, path: Optional[Path] = None) -> None:
    """Removes profile `name`, and its key from the keys file when no other profile names that variable."""
    path = path or default_path(environ)
    data = _raw(path)
    profiles = data.get("profile") or {}
    if name not in profiles:
        raise LLMConfigError(f"No LLM profile {name!r}")
    var = profiles.pop(name).get("api_key_env")
    if data.get("default") == name:
        data.pop("default")   # no shared LLM, rather than another profile chosen for it
    _write_config(path, data)
    if var and var.startswith("THERAMIN_LLM_KEY_") and not any(p.get("api_key_env") == var for p in profiles.values()):
        kp = keys_path(environ)
        keys = _read_keys(kp)
        if keys.pop(var, None) is not None:
            _write_private(kp, "# API keys for llm.toml's profiles (llm_config.py): KEY=VALUE, this file's owner only\n"
                           + "".join(f"{k}={v}\n" for k, v in keys.items()))


def normal_url(url: str, kind: Optional[str] = None) -> str:
    """An address as typed -- 192.168.1.5, host:11434, http://host:11434 -- as the OpenAI-compatible API's base URL:
    http:// when no scheme is given, the kind's usual port when none is, /v1 when there's no path."""
    from urllib.parse import urlsplit
    text = str(url or "").strip()
    if not text:
        raise LLMConfigError("Address: the server's name or IP address")
    if "://" not in text:
        text = "http://" + text
    parts = urlsplit(text)
    if parts.scheme.lower() not in ("http", "https") or not parts.hostname:
        raise LLMConfigError(f"Address: {url!r} isn't a server's address (http:// or https://)")
    netloc = parts.netloc
    try:
        has_port = parts.port is not None
    except ValueError:
        raise LLMConfigError(f"Address: {url!r} has a port that isn't a number from 1 to 65535") from None
    preset = PRESETS.get(kind or "") or {}
    if not has_port and parts.scheme.lower() == "http" and preset.get("url"):
        netloc += ":" + str(urlsplit(preset["url"]).port)
    path = parts.path.rstrip("/") or "/v1"
    return f"{parts.scheme.lower()}://{netloc}{path}"


def list_models(provider: str, url: Optional[str] = None, api_key: Optional[str] = None, timeout: float = 10,
                kind: Optional[str] = None) -> list[str]:
    """The model names a server offers: an OpenAI-compatible server's GET <url>/models (Ollama, LM Studio and vLLM
    all answer it); for Claude, the current models. Errors say what to look at, in words."""
    if provider == "anthropic":
        return list(CLAUDE_MODELS)
    import socket
    import urllib.error
    import urllib.request
    from urllib.parse import urlsplit
    url = normal_url(url or "", kind)
    where = urlsplit(url).netloc
    req = urllib.request.Request(url + "/models", headers={"Authorization": f"Bearer {api_key}"} if api_key else {})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = json.loads(r.read(2_000_000) or b"{}")
    except urllib.error.HTTPError as exc:
        why = {401: "it wants an API key", 403: "it refused the API key"}.get(exc.code, f"HTTP {exc.code}")
        raise LLMConfigError(f"{url}/models answered, but not with a list of models ({why})") from None
    except (socket.timeout, TimeoutError):
        raise LLMConfigError(f"Nothing answered at {where} within {timeout:g} seconds: is the server running, "
                             "listening on the network, and does its firewall allow this port?") from None
    except urllib.error.URLError as exc:
        reason = exc.reason
        if isinstance(reason, ConnectionRefusedError):
            raise LLMConfigError(f"{where} refused the connection: nothing is listening on that port") from None
        if isinstance(reason, (socket.timeout, TimeoutError)):
            raise LLMConfigError(f"Nothing answered at {where} within {timeout:g} seconds: is the server running, "
                                 "listening on the network, and does its firewall allow this port?") from None
        if isinstance(reason, socket.gaierror):
            raise LLMConfigError(f"{urlsplit(url).hostname}: no such host name") from None
        raise LLMConfigError(f"{where}: {reason}") from None
    except (OSError, ValueError) as exc:
        raise LLMConfigError(f"{where}: {exc}") from None
    return sorted({str(m.get("id")) for m in body.get("data") or [] if isinstance(m, dict) and m.get("id")})


def check(profile: Profile) -> dict:
    """One real request through the Ask panel's own code: can the model be reached, and does it call a tool?"""
    from theramin_core.core import case_ask
    out: dict[str, Any] = {"profile": profile.name, "model": profile.model, "ok": False}
    t = time.monotonic()
    try:
        p = profile.build()
        p.use_tools([("ping", None, "The connection check: call this with ok set to true.",
                      {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]})])
        messages: list = []
        p.user(messages, "This is a connection check, not a question about a case. Call the ping tool with ok=true.")
        turn = p.turn(messages, final=False)
        called = any(name == "ping" for _, name, _ in turn.calls)
        out.update(ok=called, tool_called=called, reply=(turn.text or "")[:300], usage=turn.usage,
                   error=None if called else "The model answered but didn't call the tool: the Ask panel needs tool calls")
    except (LLMConfigError, case_ask.AskError) as exc:
        out["error"] = str(exc)
    except Exception as exc:  # noqa: BLE001 -- the SDK's own errors (auth, network), reported as they are
        out["error"] = f"{type(exc).__name__}: {exc}"
    out["seconds"] = round(time.monotonic() - t, 1)
    return out


# ---- per-case permission for a provider that needs it ----

def consent_path(case_dir: Path) -> Path:
    return case_dir / CONSENT_FILE


def case_consent(case_dir: Path, profile: Profile) -> Optional[dict]:
    """The permission this case has given profile's endpoint, or None (always a dict when none is needed)."""
    if not profile.needs_consent:
        return {"needed": False}
    try:
        data = json.loads(consent_path(case_dir).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    grant = (data.get("endpoints") or {}).get(profile.endpoint)
    return grant if isinstance(grant, dict) and grant.get("allowed") else None


def set_case_consent(case_dir: Path, profile: Profile, allowed: bool, by: str = "") -> dict:
    """Give or withdraw this case's permission for profile's endpoint; every change is kept in the file's history."""
    path = consent_path(case_dir)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        data = {}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entry = {"allowed": allowed, "at": now, "by": by, "profile": profile.name, "provider": profile.provider,
             "model": profile.model, "url": profile.url}
    data.setdefault("endpoints", {})[profile.endpoint] = entry
    data.setdefault("history", []).append({"endpoint": profile.endpoint, **entry})
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(data, indent=1), encoding="utf-8")
    tmp.replace(path)
    return entry


# ---- Each analyst's own PC: an Ollama on the computer they browse from, instead of the case's shared LLM ----
# llm_users.json beside llm.toml: {who: {"model", "port"}}; who is the case server's login name ("user:NAME"), or
# without a login the browser's address ("addr:A"). The address the questions go to is where that analyst browses
# from at the time, so a laptop that moves keeps working.
MINE_FILE = "llm_users.json"
OWN_PORT = 11434


def mine_path(environ=os.environ) -> Path:
    return default_path(environ).parent / MINE_FILE


def _mine_all(path: Path) -> dict:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def load_mine(who: str, environ=os.environ) -> Optional[dict]:
    """The analyst's choice ({"model", "port"}), or None: the case's shared LLM."""
    choice = _mine_all(mine_path(environ)).get(who)
    if not isinstance(choice, dict) or not str(choice.get("model") or "").strip():
        return None
    try:
        port = int(choice.get("port") or OWN_PORT)
    except (TypeError, ValueError):
        port = OWN_PORT
    return {"model": str(choice["model"]).strip(), "port": port if 0 < port < 65536 else OWN_PORT}


def save_mine(who: str, model: Optional[str], port: Any = OWN_PORT, environ=os.environ) -> Optional[dict]:
    """Keep (model given) or drop (None: back to the shared LLM) an analyst's own-PC choice."""
    path = mine_path(environ)
    data = _mine_all(path)
    if model is None:
        data.pop(who, None)
    else:
        model = str(model).strip()
        if not model or len(model) > 200:
            raise LLMConfigError("Model: the name your Ollama lists (ollama list)")
        try:
            port = int(port or OWN_PORT)
        except (TypeError, ValueError):
            raise LLMConfigError("Port: a number from 1 to 65535") from None
        if not 0 < port < 65536:
            raise LLMConfigError("Port: a number from 1 to 65535")
        data[who] = {"model": model, "port": port}
    _write_private(path, json.dumps(data, indent=1, sort_keys=True) + "\n")
    return data.get(who)


def own_url(address: str, port: int) -> str:
    """The OpenAI-compatible address of Ollama on the analyst's computer."""
    host = f"[{address}]" if ":" in address else address
    return f"http://{host}:{port}/v1"


def own_profile(choice: dict, address: str) -> Profile:
    """The analyst's own PC as a profile: private (their own machine: no per-case permission)."""
    return Profile(name="my own PC", provider="openai", model=choice["model"], url=own_url(address, choice["port"]),
                   private=True, kind="ollama")


# ---- the case server's shared LLM, set from theramin's menu (option 5, then a) ----

SHARED = "shared"   # the profile name the menu writes


def shared(environ=os.environ, path: Optional[Path] = None) -> Optional[Profile]:
    """The shared LLM (the default profile), or None."""
    cfg = load(environ, path)
    return cfg.profiles.get(cfg.default) if cfg.default else None


def set_shared(kind: str, model: str, url: Optional[str] = None, api_key: Optional[str] = None,
               private: bool = False, environ=os.environ, path: Optional[Path] = None) -> Profile:
    """The shared LLM from now on: profile "shared", the default. The one it replaces goes, with its key (a key not
    typed again is kept when the server stays a Claude one)."""
    preset = PRESETS.get(kind)
    if preset is None:
        raise LLMConfigError("Server: one of " + ", ".join(PRESETS))
    path = path or default_path(environ)
    old = _raw(path)
    old_name = old.get("default")
    old_prof = (old.get("profile") or {}).get(old_name) or {}
    fields = {"kind": kind, "provider": preset["provider"], "model": str(model or "").strip() or preset["model"],
              "url": normal_url(url or preset["url"], kind) if preset["provider"] == "openai" else None,
              "private": bool(private) or None}
    if not api_key and old_prof.get("provider") == fields["provider"] == "anthropic" and old_prof.get("api_key_env"):
        fields["api_key_env"] = old_prof["api_key_env"]   # the same Claude key, not typed again
    if old_name and old_name in (old.get("profile") or {}) and "api_key_env" not in fields:
        delete_profile(old_name, environ, path)   # with its key, unless that key is kept above
    return save_profile(SHARED, fields, api_key=api_key, make_default=True, environ=environ, path=path)


def clear_shared(environ=os.environ, path: Optional[Path] = None) -> Optional[str]:
    """No shared LLM: the default profile goes (with its key); the name removed, or None when there was none."""
    path = path or default_path(environ)
    data = _raw(path)
    name = data.get("default")
    if not name:
        return None
    if name in (data.get("profile") or {}):
        delete_profile(name, environ, path)
    else:
        data.pop("default")
        _write_config(path, data)
    return name


def describe_shared(p: Optional[Profile]) -> list[tuple[str, str]]:
    """The shared LLM in words, for the menu: (label, value) rows."""
    if p is None:
        return [("Shared LLM", "none: each analyst uses Ollama on their own PC (the Ask page), and leads can't run")]
    rows = [("Server", PRESETS.get(p.kind or "", {}).get("label") or ("Claude (Anthropic API)" if p.provider == "anthropic"
                                                                      else "OpenAI-compatible API")),
            ("Model", p.model)]
    if p.provider == "openai":
        rows.append(("Address", p.url or ""))
    env = p.key_env()
    if env:
        rows.append(("API key", "set" if os.environ.get(env) else f"not set ({env})"))
    rows.append(("Case data", "stays on this machine" if not p.sends_off_machine else
                 "sent to it; " + ("your own server, no permission asked" if p.private else
                                   "each case must allow that on its Ask page first")))
    return rows


def main(argv: Optional[list] = None) -> int:
    """th_llm_config.py: the case server's shared LLM, for theramin's menu (option 5, then a). Run as the case
    server's user with THERAMIN_LLM_CONFIG and THERAMIN_LLM_KEYS set (the menu does); an API key is read from
    standard input, never from the command line."""
    import argparse
    import sys
    p = argparse.ArgumentParser(prog="th_llm_config.py", description=main.__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("show", help="The shared LLM, in words")
    m = sub.add_parser("models", help="The models a server offers, one a line")
    s = sub.add_parser("set", help="Make this the shared LLM")
    for a in (m, s):
        a.add_argument("--kind", required=True, choices=list(PRESETS))
        a.add_argument("--url", help="Its address: a name or IP address, host:port, or a URL (default: the kind's own "
                                     "on this machine)")
        a.add_argument("--key-stdin", action="store_true", help="Read an API key from standard input")
    s.add_argument("--model", default="")
    s.add_argument("--private", action="store_true", help="Your own server: no case's permission asked")
    sub.add_parser("check", help="One request through the shared LLM: does it answer and call a tool?")
    sub.add_parser("clear", help="No shared LLM")
    args = p.parse_args(argv)
    apply_keys()
    key = sys.stdin.readline().strip() or None if getattr(args, "key_stdin", False) else None
    try:
        if args.cmd == "show":
            for label, value in describe_shared(shared()):
                print(f"{label}\t{value}")
        elif args.cmd == "models":
            preset = PRESETS[args.kind]
            for name in list_models(preset["provider"], args.url or preset["url"], key, kind=args.kind):
                print(name)
        elif args.cmd == "set":
            set_shared(args.kind, args.model, args.url, key, args.private)
        elif args.cmd == "check":
            prof = shared()
            if prof is None:
                print("No shared LLM", file=sys.stderr)
                return 1
            got = check(prof)
            print(f"OK: {got['model']} answered and called the tool ({got['seconds']} s)" if got["ok"]
                  else f"Failed: {got.get('error') or 'no answer'}")
            return 0 if got["ok"] else 1
        elif args.cmd == "clear":
            print("Removed" if clear_shared() else "There was no shared LLM")
    except LLMConfigError as exc:
        print(exc, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
