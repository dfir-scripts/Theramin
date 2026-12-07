#!/usr/bin/env python3
r"""
case_ask.py
============
The case summary's Ask panel: a question about the case answered by an LLM
that investigates it with case_mcp.py's read-only tools. Runs inside
th_case_query.py (installed beside it as /opt/venv/bin/th_case_ask.py):

    th_case_query.py /cases/sample-case --llm anthropic                    # Claude (the anthropic package)
    th_case_query.py /cases/sample-case --llm openai --llm-model qwen3:4b  # Ollama, llama.cpp, LM Studio, vLLM ...
          [--llm-url http://127.0.0.1:11434/v1]

anthropic: the Claude API through the official SDK, which finds its
credentials itself (ANTHROPIC_API_KEY, ...). Every tool result the model reads
is sent to Anthropic. openai: any server speaking the OpenAI chat-completions
API with tool calls; nothing leaves the machine if it runs here. Its key, if it
needs one, comes from the environment variable --llm-key-env names.

One question runs the tool loop (at most max_steps tool rounds) in its own
thread; the page polls its events. Conversations stay in memory until the
server stops. Each answer is logged beside the tool calls
(<case>/th_case_mcp_log.jsonl), and every doc_id it cites is looked up; an answer
written without one tool call is sent back once to be checked against the case.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Optional

try:
    from theramin_core.core.case_mcp import INSTRUCTIONS, LOG_NAME, TOOLS, Case, call_tool, record_summaries, tool_specs
except ImportError:  # installed in /opt/venv/bin beside th_case_mcp.py
    from th_case_mcp import INSTRUCTIONS, LOG_NAME, TOOLS, Case, call_tool, record_summaries, tool_specs

DEFAULT_MODEL = "claude-opus-5-5"
DEFAULT_OPENAI_URL = "http://127.0.0.1:11434/v1"  # Ollama's OpenAI-compatible API
DEFAULT_STEPS = 25
RESULT_CHARS = {"anthropic": 30000, "openai": 8000}  # one tool result's JSON, as the model reads it
MAX_TOKENS = 16000
EFFORT = "high"
# Models taking server-side fallbacks: "default" (server-side-fallback-2026-07-01) on the Claude API
FALLBACK_MODELS = ("claude-fable-5-1", "claude-opus-5-5", "claude-opus-5", "claude-sonnet-5-5")
MAX_RUNNING = 2
DOC_ID = re.compile(r"\b[0-9a-f]{40}\b")
BAD_DOC_ID = re.compile(r"\[([0-9a-f]{30,50})\]")  # cited in brackets, but not 40 hex digits: a miscopied doc_id
# 41 hex digits: a doc_id with one character too many at an end. A 9B model (qwen3.5:9b, the playbook on four hosts,
# 2026-11-24) wrote 26 of 28 such IDs with a "c" before the real one; 25 were a record once it was dropped.
LONG_DOC_ID = re.compile(r"\b[0-9a-f]{41}\b")
# "[doc_0296...]", "[doc_id: 0296...]": a doc_id written with its column's name in front (qwen3.5:9b, case 4's eval,
# 2026-12-05). The name is dropped, so the ID is the page's link and is looked up.
DOC_ID_LABEL = re.compile(r"\bdoc(?:_?id)?[:_=\s]*(?=[0-9a-f]{40}\b)", re.I)

ASK = """\
You answer an analyst's questions about this case in the case summary's Ask panel, investigating with the tools.
Cite the record behind each factual claim by its doc_id in square brackets, e.g. [c9871b79874a9b6c9edd3f87e5f0a6d1a4c9bd02];
the page turns them into links to the record. Copy doc_ids exactly from tool results: never write one from memory.
Base each answer on tool results from this question: an earlier answer in the conversation may be wrong, so check
it again before repeating it, and fetch the records a question asks for (get_records, saved_query). A tool that
returns an error says what was wrong: correct the arguments and call it again before answering. Say what the
data doesn't show, which query came back empty, and whether that may be because an artifact wasn't parsed. Times
are UTC. Answer in short paragraphs or lists (no tables)."""
CHECK = ("Check that answer against the case with the tools before giving it: it used no tool results from this "
         "question. If the question needs none, give the same answer again.")
# A thinking model can end its turn with all of it in the reasoning and no text or tool call (qwen3.5:9b on
# Ollama, now and then): asked once more instead of showing an empty answer.
EMPTY = ("You stopped without writing an answer. Answer the question now from what the tools returned, citing the "
         "records; call a tool first if you still need one.")
EMPTY_NOTE = "(The model stopped without an answer: asked it once more.)"
# An answer whose citations don't hold, sent back once: it cites IDs that aren't records, or none although this
# question's tool results held records. A 9B model (qwen3.5:9b, case 4's eval, 2026-12-05) failed 13 of 39 answers
# so, mostly with the facts right: "[c928]", "[cited in first threat row]" or nothing in place of the doc_ids.
CITE = ("Your answer {problem}. Cite the record behind each factual claim by its doc_id in square brackets, copied "
        "exactly from this question's tool results (40 hex digits); call get_records or the tool again if you need "
        "them. Write the whole answer again with those citations, keeping only what the records support. If no "
        "record is behind it (a count, or a query that came back empty), say which query and give the answer again.")
CITE_NOTE = "(The answer {problem}: asked once to cite the records.)"


def is_loopback_url(url: str) -> bool:
    """A URL whose host is this machine (localhost, 127.0.0.0/8, ::1): what it's sent stays here."""
    import ipaddress
    host = re.sub(r"^\w+://", "", url or "").split("/")[0].rsplit("@", 1)[-1]
    host = host[1:host.find("]")] if host.startswith("[") else host.split(":")[0]
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class AskError(ValueError):
    """A question that can't be asked now (busy, unknown conversation, no question)."""


# ---- providers: one model turn, and how results go back ----

class Turn:
    def __init__(self, text: str, calls: list[tuple[str, str, Any]], stop: str, usage: dict):
        self.text, self.calls, self.stop, self.usage = text, calls, stop, usage


class AnthropicProvider:
    name = "anthropic"
    sends_off_machine = True

    def __init__(self, model: str = DEFAULT_MODEL, client: Any = None, api_key_env: Optional[str] = None,
                 base_url: Optional[str] = None):
        if client is None:
            try:
                import anthropic
            except ImportError:
                raise AskError("The Claude API needs the anthropic package: pip install anthropic")
            key = os.environ.get(api_key_env or "ANTHROPIC_API_KEY")
            if not key:
                raise AskError(f"No API key: set {api_key_env or 'ANTHROPIC_API_KEY'}")
            client = anthropic.Anthropic(api_key=key, **({"base_url": base_url} if base_url else {}))
        self.client, self.model = client, model
        self.use_tools(tool_specs())
        self.label = f"Claude API, {model}" + (f" at {base_url}" if base_url else "")

    def use_tools(self, specs: list) -> None:
        self.tools = [{"name": n, "description": d, "input_schema": s} for n, _, d, s in specs]

    def user(self, messages: list, text: str) -> None:
        messages.append({"role": "user", "content": text})

    def turn(self, messages: list, final: bool) -> Turn:
        extra: dict[str, Any] = {}
        if self.model in FALLBACK_MODELS:
            extra = {"betas": ["server-side-fallback-2026-07-01"], "fallbacks": "default"}
        r = self.client.beta.messages.create(
            model=self.model, max_tokens=MAX_TOKENS, system=INSTRUCTIONS + "\n\n" + ASK, tools=self.tools,
            tool_choice={"type": "none" if final else "auto"}, messages=messages, output_config={"effort": EFFORT},
            cache_control={"type": "ephemeral"}, **extra)
        if r.stop_reason == "refusal":
            d = r.stop_details
            raise AskError("The model declined to answer" + (f" ({d.category})" if d and d.category else "")
                           + ": rephrase the question, or ask about one artifact at a time")
        messages.append({"role": "assistant", "content": r.content})  # every block, thinking included, unchanged
        calls = [(b.id, b.name, b.input) for b in r.content if b.type == "tool_use"]
        text = "\n".join(b.text for b in r.content if b.type == "text").strip()
        u = r.usage
        usage = {"input_tokens": u.input_tokens, "output_tokens": u.output_tokens,
                 "cache_read_tokens": getattr(u, "cache_read_input_tokens", 0) or 0,
                 "cache_write_tokens": getattr(u, "cache_creation_input_tokens", 0) or 0}
        return Turn(text, calls, r.stop_reason or "", usage)

    def results(self, messages: list, results: list[tuple[str, str, str, bool]]) -> None:
        messages.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": cid, "content": text, "is_error": err} for cid, _, text, err in results]})


class OpenAIProvider:
    name = "openai"

    def __init__(self, model: str, url: str = DEFAULT_OPENAI_URL, key_env: Optional[str] = None, timeout: float = 900,
                 reasoning: Optional[str] = None):
        self.model, self.url, self.timeout, self.reasoning = model, url.rstrip("/"), timeout, reasoning
        self.key = os.environ.get(key_env) if key_env else None
        self.sends_off_machine = not is_loopback_url(self.url)
        self.use_tools(tool_specs())
        self.label = f"{model} at {self.url}"

    def use_tools(self, specs: list) -> None:
        self.tools = [{"type": "function", "function": {"name": n, "description": d, "parameters": s}}
                      for n, _, d, s in specs]

    def user(self, messages: list, text: str) -> None:
        if not messages:
            messages.append({"role": "system", "content": INSTRUCTIONS + "\n\n" + ASK})
        messages.append({"role": "user", "content": text})

    def turn(self, messages: list, final: bool) -> Turn:
        # The last turn goes without tools: Ollama ignores tool_choice (docs/api/openai-compatibility.mdx, v0.40.5)
        body: dict[str, Any] = {"model": self.model, "messages": messages}
        if not final:
            body.update(tools=self.tools, tool_choice="auto")
        if self.reasoning:  # a thinking model's effort; "none" turns thinking off (Ollama: reasoning_effort)
            body["reasoning_effort"] = self.reasoning
        req = urllib.request.Request(self.url + "/chat/completions", data=json.dumps(body).encode(), method="POST",
                                     headers={"Content-Type": "application/json",
                                              **({"Authorization": f"Bearer {self.key}"} if self.key else {})})
        for attempt in (1, 2):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                    r = json.load(resp)
                break
            except urllib.error.HTTPError as exc:
                # A 5xx is asked once more: Ollama answers 500 when it can't parse the model's tool call ("expected
                # element type <function> but have <parameter>", qwen3.5:9b, 2026-12-05), and a second sample parses
                if exc.code >= 500 and attempt == 1:
                    time.sleep(1)
                    continue
                raise AskError(f"{self.url}: HTTP {exc.code}: {exc.read()[:300].decode(errors='replace')}")
            except (urllib.error.URLError, OSError, ValueError) as exc:
                raise AskError(f"{self.url}: {exc}")
        choice = (r.get("choices") or [{}])[0]
        msg = choice.get("message") or {}
        messages.append({k: v for k, v in msg.items() if k in ("role", "content", "tool_calls")} | {"role": "assistant"})
        calls = []
        for i, tc in enumerate(msg.get("tool_calls") or []):
            fn = tc.get("function") or {}
            args = fn.get("arguments")
            if isinstance(args, str):  # JSON text in OpenAI's API; Ollama has sent an object
                try:
                    args = json.loads(args) if args.strip() else {}
                except ValueError:
                    args = {"_unparsed": args}
            calls.append((tc.get("id") or f"call_{i}", fn.get("name") or "", args))
        u = r.get("usage") or {}
        usage = {"input_tokens": u.get("prompt_tokens", 0), "output_tokens": u.get("completion_tokens", 0)}
        text = re.sub(r"(?s)<think>.*?</think>", "", msg.get("content") or "").strip()  # a server that leaves it inline
        return Turn(text, calls, choice.get("finish_reason") or "", usage)

    def results(self, messages: list, results: list[tuple[str, str, str, bool]]) -> None:
        for cid, name, text, _ in results:
            messages.append({"role": "tool", "tool_call_id": cid, "name": name, "content": text})


# ---- conversations ----

def context_full(provider, usage: dict) -> int:
    """A local model's context window, when one call filled it: an OpenAI-compatible server (Ollama, LM Studio,
    vLLM) stops at its context length, and the call's input and output together are then exactly that length -- a
    power of two (Ollama's default is 4,096; 8,192 and 32,768 are common). 0 when the call didn't fill it."""
    if getattr(provider, "name", "") != "openai":
        return 0
    n = int(usage.get("input_tokens") or 0) + int(usage.get("output_tokens") or 0)
    return n if n >= 2048 and n & (n - 1) == 0 else 0


# The size suggested: twice the full one, at least 65,536 (32,768 cut off 2 of case 4's 13 questions with a 9B
# model, 2026-12-05; 65,536 none)
CONTEXT_FULL = ("(Cut off: the model's context window is full -- {n:,} tokens for the question, Ask AI's instructions "
                "and the answer together. Raise it on the model server, to {more:,}: Ollama: "
                "OLLAMA_CONTEXT_LENGTH={more} in its service's environment (systemctl edit ollama), then restart it; "
                "LM Studio: the model's Context Length, then load it again; vLLM: --max-model-len.)")


class Conversation:
    def __init__(self):
        self.id = secrets.token_hex(8)
        self.messages: list = []
        self.turns: list[dict] = []  # {question, events, done, answer, citations, usage, error}
        self.busy = False


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _brief(result: Any) -> str:
    """A tool result in a few words, for the page's step list: its tables' rows, or its error."""
    if not isinstance(result, dict):
        return ""
    if "error" in result:
        return str(result["error"])[:300]
    rows, more = 0, False

    def walk(v: Any) -> None:
        nonlocal rows, more
        if isinstance(v, dict):
            if isinstance(v.get("row_count"), int):
                rows += v["row_count"]
                more = more or bool(v.get("truncated"))
            for x in v.values():
                walk(x)
        elif isinstance(v, list):
            for x in v:
                walk(x)
    walk(result)
    if "records" in result and isinstance(result["records"], list):  # get_records
        return (f"{len(result['records'])} record(s)" + (f", {len(result['not_found'])} not found" if result.get("not_found") else "")
                + (f", {len(result['not_shown'])} more not shown (too long)" if result.get("not_shown") else ""))
    if "hosts" in result and isinstance(result["hosts"], list):  # case_overview
        return f"{len(result['hosts'])} host(s)"
    return f"{rows:,} row{'' if rows == 1 else 's'}" + (" (more not shown)" if more else "")


class Asker:
    def __init__(self, paths: list[Path], provider: Any, max_steps: int = DEFAULT_STEPS, log: Optional[Path] = None,
                 result_chars: Optional[int] = None, timeout: float = 60, query_dirs: Optional[list] = None):
        log = log or next((d / LOG_NAME for d in paths if d.is_dir()), None)
        self.case = Case(paths, timeout=timeout, log=log, max_text=result_chars or RESULT_CHARS[provider.name],
                         query_dirs=query_dirs)
        provider.use_tools(tool_specs(self.case))
        self.provider, self.max_steps = provider, max_steps
        self.conversations: dict[str, Conversation] = {}
        self.lock = threading.Lock()

    def status(self) -> dict:
        return {"enabled": True, "provider": self.provider.name, "model": self.provider.label,
                "sends_off_machine": self.provider.sends_off_machine, "max_steps": self.max_steps}

    def ask(self, question: str, conversation: Optional[str] = None, host: Optional[str] = None,
            wait: bool = False, user: Optional[str] = None, max_chars: int = 4000) -> dict:
        """user: who asked (the case server's login name), kept in the turn and the log. max_chars: the question's
        limit (the page's; the leads run's incident questions carry their leads' accounts and are longer)."""
        question = (question or "").strip()
        if not question:
            raise AskError("No question")
        if len(question) > max_chars:
            raise AskError(f"The question is over {max_chars:,} characters")
        with self.lock:
            if conversation:
                conv = self.conversations.get(conversation)
                if conv is None:
                    raise AskError("Unknown conversation (the server was restarted?): start a new one")
            else:
                conv = Conversation()
                self.conversations[conv.id] = conv
            if conv.busy:
                raise AskError("This conversation is still answering the last question")
            if sum(c.busy for c in self.conversations.values()) >= MAX_RUNNING:
                raise AskError(f"{MAX_RUNNING} questions are already running: wait for one to finish")
            conv.busy = True
            turn = {"question": question, "host": host or None, "user": user or None, "events": [], "done": False, "answer": None,
                    "citations": {}, "usage": {}, "error": None, "cite_retry": None, "started": _now()}
            conv.turns.append(turn)
        worker = threading.Thread(target=self._run, args=(conv, turn), daemon=True)
        worker.start()
        if wait:
            worker.join()
        return {"conversation": conv.id, "turn": len(conv.turns) - 1}

    def turn(self, conversation: str, n: int) -> dict:
        conv = self.conversations.get(conversation)
        if conv is None or not 0 <= n < len(conv.turns):
            raise AskError("Unknown conversation or question")
        with self.lock:
            return json.loads(json.dumps(conv.turns[n], default=str))

    def _run(self, conv: Conversation, turn: dict) -> None:
        p, t0 = self.provider, time.monotonic()
        try:
            text = turn["question"]
            if turn["host"]:
                text = f"(Host selected in the summary: {turn['host']})\n{text}"
            p.user(conv.messages, text)
            checked = retried = False
            cited_checked, seen_ids, before = False, set(), ""  # before: the answer sent back to be cited
            for step in range(self.max_steps + 1):
                final = step == self.max_steps
                if final:
                    p.user(conv.messages, f"That was {self.max_steps} rounds of tool calls, the most allowed for one "
                                          "question: answer now from what you found, and say what is left to check.")
                r = p.turn(conv.messages, final)
                with self.lock:
                    for k, v in r.usage.items():
                        turn["usage"][k] = turn["usage"].get(k, 0) + (v or 0)
                if not r.calls and not r.text and not final and not retried and not before \
                        and r.stop not in ("max_tokens", "length"):
                    retried = True  # once; a full context or output limit is reported below instead
                    with self.lock:
                        turn["events"].append({"type": "note", "text": EMPTY_NOTE})
                    p.user(conv.messages, EMPTY)
                    continue
                if not r.calls and not final and not checked and not any(e["type"] == "tool" for e in turn["events"]):
                    checked = True  # once: a question that needs no tools gets its answer on the next turn
                    with self.lock:
                        turn["events"].append({"type": "note", "text": "(Answered without querying the case: "
                                                                       "asked to check with the tools first.)"})
                    p.user(conv.messages, CHECK)
                    continue
                if not r.calls and r.text and not final and not cited_checked and r.stop not in ("max_tokens", "length"):
                    cited_checked = True  # once, after the tools were used (no tools: CHECK above)
                    problem = self._citation_problem(r.text, seen_ids)
                    if problem:
                        before = r.text
                        with self.lock:
                            turn["events"].append({"type": "note", "text": CITE_NOTE.format(problem=problem)})
                            turn["cite_retry"] = problem
                        p.user(conv.messages, CITE.format(problem=problem))
                        continue
                if not r.calls or final:
                    # the answer again after CITE: an empty one keeps the first
                    answer = r.text or before or "(The model stopped without an answer.)"
                    if r.stop in ("max_tokens", "length"):
                        full = context_full(p, r.usage)
                        answer += "\n\n" + (CONTEXT_FULL.format(n=full, more=max(65536, 2 * full)) if full else
                                             "(Cut off: the answer reached the output limit.)")
                    self._finish(turn, answer)
                    break
                if r.text:
                    with self.lock:
                        turn["events"].append({"type": "note", "text": r.text})
                results = []
                for cid, name, args in r.calls:
                    event = {"type": "tool", "name": name, "arguments": args, "running": True}
                    with self.lock:
                        turn["events"].append(event)
                    started = time.monotonic()
                    if name not in TOOLS or not isinstance(args, dict):
                        result, err = {"error": f"No tool {name!r} with those arguments"}, True
                    else:
                        result, err = call_tool(self.case, name, args)
                    text = json.dumps(result, ensure_ascii=False, default=str)
                    with self.lock:
                        event.update(running=False, seconds=round(time.monotonic() - started, 2), error=err,
                                     summary=_brief(result))
                    results.append((cid, name, text, err))
                    if not err:
                        seen_ids.update(DOC_ID.findall(text))
                p.results(conv.messages, results)
        except AskError as exc:
            with self.lock:
                turn["error"] = str(exc)
        except Exception as exc:  # noqa: BLE001 -- shown on the page; the server keeps running
            with self.lock:
                turn["error"] = f"{type(exc).__name__}: {exc}"
        finally:
            with self.lock:
                turn["done"], turn["seconds"] = True, round(time.monotonic() - t0, 1)
                conv.busy = False
            self._log(conv, turn)

    def _repair_ids(self, answer: str) -> str:
        """A 41-digit ID that is one record with its first or last digit dropped, and only one, written as that
        record's ID, with a note saying so; any other stays as written (and is reported unchecked)."""
        answer = DOC_ID_LABEL.sub("", answer)
        long_ids = list(dict.fromkeys(LONG_DOC_ID.findall(answer)))[:50]
        if not long_ids:
            return answer
        options = {i: [i[1:], i[:-1]] for i in long_ids}
        try:
            real = set(record_summaries(self.case, sorted({c for v in options.values() for c in v})))
        except Exception:  # noqa: BLE001 -- left as written: the note below calls them unchecked
            return answer
        fixed = {}
        for i, cands in options.items():
            hits = [c for c in cands if c in real]
            if len(set(hits)) == 1:
                fixed[i] = hits[0]
        for i, c in fixed.items():
            answer = re.sub(rf"\b{i}\b", c, answer)
        if fixed:
            answer += (f"\n\n({len(fixed)} cited ID{'s were' if len(fixed) > 1 else ' was'} miscopied by the model with one "
                       f"digit too many: corrected to the record{'s' if len(fixed) > 1 else ''} "
                       f"{'they match' if len(fixed) > 1 else 'it matches'}.)")
        return answer

    def _citation_problem(self, answer: str, seen_ids: set) -> Optional[str]:
        """What is wrong with an answer's citations, or None: IDs that aren't records (after _repair_ids; one the
        tool results showed counts as one without a lookup), or none cited although the tool results held records."""
        answer = self._repair_ids(answer)
        bad = [i for i in BAD_DOC_ID.findall(answer) if len(i) != 40]
        ids = list(dict.fromkeys(DOC_ID.findall(answer)))[:50]
        unknown = [i for i in ids if i not in seen_ids]
        if unknown:
            try:
                real = set(record_summaries(self.case, unknown))
            except Exception:  # noqa: BLE001 -- not looked up: not called wrong
                real = set(unknown)
            bad += [i for i in unknown if i not in real]
        if bad:
            bad = list(dict.fromkeys(bad))
            return (f"cites {len(bad)} ID{'s' if len(bad) > 1 else ''} that {'are' if len(bad) > 1 else 'is'} not a "
                    f"record in this case: {', '.join(bad[:5])}{' ...' if len(bad) > 5 else ''}")
        if not ids and seen_ids:
            return "cites no record, though the tool results held records"
        return None

    def _finish(self, turn: dict, answer: str) -> None:
        answer = self._repair_ids(answer)
        bad = list(dict.fromkeys(i for i in BAD_DOC_ID.findall(answer) if len(i) != 40))
        if bad:
            answer += (f"\n\n({len(bad)} cited ID{'s are' if len(bad) > 1 else ' is'} not a record's doc_id (40 hex "
                       f"digits): {', '.join(bad)}. The claim{'s' if len(bad) > 1 else ''} citing "
                       f"{'them are' if len(bad) > 1 else 'it is'} unchecked.)")
        ids = list(dict.fromkeys(DOC_ID.findall(answer)))[:50]
        cited: dict[str, Any] = {i: None for i in ids}
        if ids:
            try:
                cited.update(record_summaries(self.case, ids))
            except Exception:  # noqa: BLE001 -- left unchecked (None), as a failed lookup always was
                pass
        with self.lock:
            turn["answer"], turn["citations"] = answer, cited

    def _log(self, conv: Conversation, turn: dict) -> None:
        if not self.case.log:
            return
        entry = {"time": _now(), "ask": turn["question"], "user": turn.get("user"), "conversation": conv.id, "host": turn["host"],
                 "model": self.provider.label, "answer": turn["answer"], "error": turn["error"],
                 "tool_calls": sum(e["type"] == "tool" for e in turn["events"]), "usage": turn["usage"],
                 "uncited": [i for i, v in turn["citations"].items() if v is None], "seconds": turn.get("seconds"),
                 "cite_retry": turn.get("cite_retry")}
        try:
            with self.case.log.open("a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False, default=str) + "\n")
        except OSError:
            self.case.log = None


def provider_from_args(llm: str, model: Optional[str], url: Optional[str], key_env: Optional[str],
                       reasoning: Optional[str] = None):
    if llm == "anthropic":
        try:
            return AnthropicProvider(model or DEFAULT_MODEL, api_key_env=key_env)
        except AskError as exc:
            raise SystemExit(f"--llm anthropic: {exc}")
    if not model:
        raise SystemExit("--llm openai needs --llm-model (the model's name on that server, e.g. qwen3:4b)")
    return OpenAIProvider(model, url or DEFAULT_OPENAI_URL, key_env, reasoning=reasoning)
