"""Interactive installer for a plain SSH session.

Arrow keys move, Space toggles, Enter expands a section or confirms install.
Every option says what you get, what you lose, and two or more honest trade-offs.
No extra Python packages. Re-run it later; saved answers.json is the starting point.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from lib.models import machine_profile, suggest_defaults


PRESETS = {
    "finance": {
        "label": "Finance",
        "summary": "Long retention, a full audit trail, and no web search.",
        "chat_retention_days": "2555",
        "audit_retention_years": "7",
        "content_logging": "off",
        "memory_enabled": False,
        "memory_user_toggle": False,
        "addons": [],
        "groups": ["finance", "audit"],
        "recommended": False,
    },
    "schools": {
        "label": "Schools",
        "summary": "A school year of chats, no web search, and memory left off.",
        "chat_retention_days": "365",
        "audit_retention_years": "6",
        "content_logging": "off",
        "memory_enabled": False,
        "memory_user_toggle": False,
        "addons": [],
        "groups": ["staff", "students"],
        "recommended": True,
    },
    "small-business": {
        "label": "Small business",
        "summary": "A year of chats, memory people can turn on, web search left off until you enable it.",
        "chat_retention_days": "365",
        "audit_retention_years": "6",
        "content_logging": "off",
        "memory_enabled": True,
        "memory_user_toggle": True,
        "addons": [],
        "groups": ["team"],
        "recommended": False,
    },
    "email-contract": {
        "label": "Email and contracts",
        "summary": "Six years of chats, documents on, memory off so one matter does not leak into the next.",
        "chat_retention_days": "2190",
        "audit_retention_years": "7",
        "content_logging": "off",
        "memory_enabled": False,
        "memory_user_toggle": False,
        "addons": [],
        "groups": ["legal", "contracts"],
        "recommended": False,
    },
}


@dataclass
class Choice:
    id: str
    label: str
    if_on: str
    if_off: str
    pros: tuple[str, ...]
    cons: tuple[str, ...]
    recommended: bool = False


@dataclass
class Section:
    id: str
    title: str
    kind: str
    choices: tuple[Choice, ...] = ()
    help_text: str = ""
    open: bool = True


@dataclass
class Installer:
    sections: list[Section]
    values: dict
    profile: dict
    index: int = 0
    done: bool = False
    message: str = ""
    _rows: list[tuple] = field(default_factory=list)

    def visible_rows(self) -> list[tuple]:
        rows = []
        for section in self.sections:
            rows.append(("section", section.id, section.title))
            if not section.open:
                continue
            if section.kind == "choice":
                for choice in section.choices:
                    rows.append(("choice", section.id, choice.id))
            elif section.kind == "text":
                rows.append(("text", section.id, section.id))
            elif section.kind == "info":
                rows.append(("info", section.id, section.id))
            elif section.kind == "action":
                rows.append(("action", section.id, section.id))
        self._rows = rows
        return rows

    def handle(self, key: str) -> None:
        rows = self.visible_rows()
        if not rows:
            return
        self.index = max(0, min(self.index, len(rows) - 1))
        if key in {"up", "k"}:
            self.index = max(0, self.index - 1)
            return
        if key in {"down", "j"}:
            self.index = min(len(rows) - 1, self.index + 1)
            return
        kind, section_id, item_id = rows[self.index]
        section = self._section(section_id)
        if key in {"enter", "return"} and kind == "section":
            section.open = not section.open
            return
        if key in {"enter", "return", "space"} and kind == "choice":
            self.values[section_id] = item_id
            if section_id == "preset":
                self._apply_preset(item_id)
            return
        if key in {"enter", "return"} and kind == "action":
            missing = self._missing()
            if missing:
                self.message = missing
                return
            self.done = True
            self.message = "Ready to install."
            return
        if kind == "text" and key == "backspace":
            self.values[section_id] = str(self.values.get(section_id) or "")[:-1]
            return
        if kind == "text" and len(key) == 1 and key.isprintable() and key not in {"\x1b"}:
            current = str(self.values.get(section_id) or "")
            if len(current) < 80:
                self.values[section_id] = current + key

    def play(self, keys: list[str]) -> None:
        for key in keys:
            if self.done:
                break
            self.handle(key)

    def answers(self) -> dict:
        preset = PRESETS.get(self.values.get("preset") or "", {})
        engine = self.values.get("engine") or self.profile.get("engine") or "ollama"
        model = self.values.get("model") or self.profile.get("model") or "qwen2.5:3b"
        groups = preset.get("groups") or ["staff"]
        addons = list(preset.get("addons") or [])
        if self.values.get("web") == "on" and "searxng" not in addons:
            addons.append("searxng")
        if self.values.get("web") == "off":
            addons = [name for name in addons if name != "searxng"]
        storage = str(self.values.get("storage_root") or "").strip()
        return {
            "org_name": self.values.get("org_name") or "Wingman",
            "admin_email": self.values.get("admin_email") or "",
            "auth": self.values.get("auth") or "later",
            "engine": engine,
            "model": model,
            "groups": groups,
            "addons": addons,
            "preset": self.values.get("preset") or "",
            "chat_retention_days": str(preset.get("chat_retention_days") or self.values.get("chat_retention_days") or "365"),
            "audit_retention_years": str(preset.get("audit_retention_years") or "6"),
            "content_logging": preset.get("content_logging") or "off",
            "memory_enabled": bool(preset.get("memory_enabled", False)) if self.values.get("preset") else bool(self.values.get("memory") == "on"),
            "memory_user_toggle": bool(preset.get("memory_user_toggle", True)) if self.values.get("preset") else True,
            "storage_root": storage,
            "four_bit": self.values.get("four_bit", "on") != "off",
            "vllm_quant": "none" if self.values.get("four_bit") == "off" else (self.values.get("quant") or "awq"),
            "tier": self.profile.get("tier") or "",
        }

    def render(self, width: int = 78) -> str:
        rows = self.visible_rows()
        self.index = max(0, min(self.index, max(0, len(rows) - 1)))
        tier = self.profile.get("tier") or "cpu"
        hardware = self.profile.get("hardware_line") or "Hardware not read yet."
        lines = [
            _fit("Wingman setup", width),
            _fit(hardware, width),
            _fit(f"This machine: {tier}. {self.profile.get('engine_line') or ''}", width),
            "─" * width,
        ]
        for position, row in enumerate(rows):
            kind, section_id, item_id = row
            mark = ">" if position == self.index else " "
            if kind == "section":
                section = self._section(section_id)
                arrow = "▾" if section.open else "▸"
                lines.append(_fit(f"{mark} {arrow} {section.title}", width))
                continue
            if kind == "choice":
                choice = self._choice(section_id, item_id)
                selected = self.values.get(section_id) == item_id
                badge = "  Recommended for most" if choice.recommended else ""
                tick = "*" if selected else " "
                lines.append(_fit(f"{mark}   {tick} {choice.label}{badge}", width))
                continue
            if kind == "text":
                shown = self.values.get(section_id) or ""
                lines.append(_fit(f"{mark}   {self._section(section_id).title}: {shown}", width))
                continue
            if kind == "info":
                lines.append(_fit(f"{mark}   {self._section(section_id).help_text}", width))
                continue
            if kind == "action":
                lines.append(_fit(f"{mark}   [ Install with these settings ]", width))
        lines.append("─" * width)
        lines.extend(self._detail(width))
        if self.message:
            lines.append(_fit(self.message, width))
        lines.append(_fit("Up/Down move   Space or Enter selects   Enter on a heading folds it   q quits", width))
        return "\n".join(lines) + "\n"

    def _detail(self, width: int) -> list[str]:
        rows = self._rows
        if not rows:
            return []
        kind, section_id, item_id = rows[self.index]
        if kind != "choice":
            section = self._section(section_id)
            text = section.help_text or "Fold a heading with Enter. Select a line with Space."
            return [_fit(text, width)]
        choice = self._choice(section_id, item_id)
        block = [
            _fit(f"If on: {choice.if_on}", width),
            _fit(f"If off: {choice.if_off}", width),
        ]
        for line in choice.pros:
            block.append(_fit(f"  + {line}", width))
        for line in choice.cons:
            block.append(_fit(f"  - {line}", width))
        return block

    def _section(self, section_id: str) -> Section:
        for section in self.sections:
            if section.id == section_id:
                return section
        raise KeyError(section_id)

    def _choice(self, section_id: str, choice_id: str) -> Choice:
        for choice in self._section(section_id).choices:
            if choice.id == choice_id:
                return choice
        raise KeyError(choice_id)

    def _apply_preset(self, preset_id: str) -> None:
        preset = PRESETS.get(preset_id)
        if not preset:
            return
        self.values["chat_retention_days"] = preset["chat_retention_days"]
        self.values["memory"] = "on" if preset["memory_enabled"] else "off"
        self.values["web"] = "on" if "searxng" in preset["addons"] else "off"

    def _missing(self) -> str:
        email = str(self.values.get("admin_email") or "")
        if "@" not in email:
            return "Type the break-glass admin email before installing."
        if not str(self.values.get("org_name") or "").strip():
            return "Type the organization name before installing."
        return ""


def build_installer(hardware, *, existing: dict | None = None, lspci: str = "", chassis: str = "") -> Installer:
    profile = machine_profile(hardware, lspci=lspci, chassis=chassis)
    defaults = suggest_defaults(hardware, profile)
    profile = {**profile, **defaults}
    existing = existing or {}
    values = {
        "preset": existing.get("preset") or "schools",
        "engine": existing.get("engine") or defaults["engine"],
        "model": existing.get("model") or defaults["model"],
        "four_bit": "off" if existing.get("four_bit") is False else "on",
        "quant": existing.get("vllm_quant") or defaults.get("vllm_quant") or "awq",
        "auth": existing.get("auth") or "later",
        "memory": "on" if existing.get("memory_enabled") else "off",
        "web": "on" if "searxng" in (existing.get("addons") or []) else "off",
        "org_name": existing.get("org_name") or "",
        "admin_email": existing.get("admin_email") or "",
        "storage_root": existing.get("storage_root") or "",
        "chat_retention_days": str(existing.get("chat_retention_days") or "365"),
    }
    if not existing.get("memory_enabled") and not existing:
        preset = PRESETS[values["preset"]]
        values["memory"] = "on" if preset["memory_enabled"] else "off"
    sections = [
        _info("hardware", "This computer", profile.get("hardware_line") or ""),
        _choice_section(
            "preset",
            "Industry preset",
            [
                _preset_choice(key, row)
                for key, row in PRESETS.items()
            ],
            "A preset sets retention, audit, memory, and whether web search starts off. You can change each line afterwards.",
        ),
        _choice_section(
            "engine",
            "Chat engine",
            _engine_choices(profile),
            "Ollama is the usual engine. vLLM is for an NVIDIA GPU when several people chat at once.",
        ),
        _choice_section(
            "model",
            "Model",
            _model_choices(profile),
            "The model stays on this server. People do not download it to their laptops.",
        ),
        _choice_section(
            "four_bit",
            "4-bit weights on vLLM",
            [
                Choice(
                    "on",
                    "4-bit on",
                    "vLLM loads a 4-bit copy (AWQ, GPTQ, or bitsandbytes). Most of the catalog fits.",
                    "You would be using full weights, which need much more memory.",
                    ("A 7B model fits on a 8–12 GB GPU.", "Answers stay usable for office drafts.", "The catalog is published as AWQ."),
                    ("A little less precise than full weights.", "GPTQ and bitsandbytes only apply when the checkpoint matches."),
                    recommended=True,
                ),
                Choice(
                    "off",
                    "4-bit off",
                    "You ask for full-precision weights. This package has no pinned full-size checkpoint, so install stops rather than guessing a download.",
                    "You keep the 4-bit path and the install can finish.",
                    ("Full weights are closer to the publisher's original file.",),
                    ("They are several times larger.", "This catalog does not pin a full-size file."),
                ),
            ],
        ),
        _choice_section(
            "quant",
            "vLLM quantization",
            [
                Choice(
                    "awq",
                    "AWQ",
                    "vLLM loads the pinned AWQ checkpoint from the catalog.",
                    "You do not use the checkpoint this catalog was tested with.",
                    ("Matches the published Qwen AWQ files.", "Pinned commit, no remote code."),
                    ("Not every Hugging Face repo is AWQ.",),
                    recommended=True,
                ),
                Choice(
                    "gptq",
                    "GPTQ",
                    "vLLM is told to expect a GPTQ checkpoint. A catalog model published only as AWQ is refused.",
                    "You stay on the tested AWQ file.",
                    ("Right choice when you paste a GPTQ repo and a 40-character commit.",),
                    ("The built-in list is AWQ, so GPTQ does not change those downloads.",),
                ),
                Choice(
                    "bitsandbytes",
                    "bitsandbytes",
                    "vLLM quantizes a full checkpoint to 4-bit on this server. The download is the large file.",
                    "You download the smaller pre-quantized file instead.",
                    ("Works when a publisher has no AWQ or GPTQ file.", "Still stays inside the allowed publisher list."),
                    ("The first download is much larger.", "The first load is slower while it quantizes."),
                ),
            ],
        ),
        _choice_section(
            "auth",
            "Sign-in",
            [
                Choice(
                    "later",
                    "Break-glass only for now",
                    "You can sign in with the local admin while the directory is still being set up.",
                    "Staff have no directory sign-in yet.",
                    ("Useful on the first afternoon.", "The password stays in a root-only file."),
                    ("Everyone would share one account if you leave it this way.", "Turn on Entra or LDAP before the team arrives."),
                    recommended=True,
                ),
                Choice(
                    "entra",
                    "Microsoft Entra ID",
                    "Staff use their work account. Wingman keeps the sign-in only when Microsoft says MFA was used.",
                    "You stay on the local admin only.",
                    ("One identity with the rest of the office.", "No password stored for those people."),
                    ("Needs an app registration and a redirect URL.", "Personal Outlook.com accounts are not accepted."),
                ),
                Choice(
                    "ldap",
                    "Active Directory (LDAPS)",
                    "Staff use their on-premises account over LDAPS on port 636.",
                    "You stay on the local admin only.",
                    ("Works when the school or company is not in Entra.", "A read-only bind account is enough."),
                    ("The directory certificate and bind password are yours to provide.", "Plain LDAP on port 389 is not offered."),
                ),
            ],
        ),
        _choice_section(
            "memory",
            "Personal memory",
            [
                Choice(
                    "off",
                    "Memory off",
                    "Chats are not given a standing note about the person.",
                    "The assistant starts from the current conversation only.",
                    ("A contract review does not remember the previous client.", "Less personal data on disk."),
                    ("People re-explain preferences each time.",),
                    recommended=profile.get("tier") in {"small-laptop", "cpu"},
                ),
                Choice(
                    "on",
                    "Memory on, people can turn it off",
                    "Each person gets a private note the assistant can see, and a switch to stop using it.",
                    "The assistant does not keep a personal note.",
                    ("Notes stay in that person's folder.", "An administrator can turn the feature off for everyone."),
                    ("A careless note can bias later answers.", "The note is still data on this server."),
                ),
            ],
        ),
        _choice_section(
            "web",
            "Web search",
            [
                Choice(
                    "off",
                    "Web search off",
                    "Answers come from local documents and the model. Nothing is sent to a search engine.",
                    "People cannot ask the assistant to look something up on the web.",
                    ("Fits finance, schools, and contracts.", "No extra container."),
                    ("Public facts may be missing or out of date.",),
                    recommended=True,
                ),
                Choice(
                    "on",
                    "Web search on (SearXNG on this server)",
                    "A local SearXNG instance can search the web. Queries leave this server for the sites SearXNG uses.",
                    "You keep every answer on-box.",
                    ("Useful for a small business that wants current public pages.", "The search engine is open source and runs here."),
                    ("Those queries are visible to the sites that answer.", "Turn it off again if a preset should stay private."),
                ),
            ],
        ),
        Section("org_name", "Organization name", "text", help_text="Shown on the admin console. It does not replace the chat product's own name."),
        Section("admin_email", "Break-glass admin email", "text", help_text="The emergency admin when the directory is down. The password is written to a root-only file and is not printed."),
        Section(
            "storage_root",
            "Optional storage path (blank keeps the local folders)",
            "text",
            help_text="Leave blank for this server's disk. Or type an absolute path such as a mounted NAS. The same per-person rules apply there.",
        ),
        Section("install", "Install", "action", help_text="Writes the answers and runs the same setup the package already uses. Run it again later to change settings."),
    ]
    installer = Installer(sections=sections, values=values, profile=profile)
    for position, row in enumerate(installer.visible_rows()):
        if row[0] == "choice":
            installer.index = position
            break
    return installer


def _info(section_id: str, title: str, text: str) -> Section:
    return Section(section_id, title, "info", help_text=text)


def _choice_section(section_id: str, title: str, choices: list[Choice], help_text: str = "") -> Section:
    return Section(section_id, title, "choice", choices=tuple(choices), help_text=help_text)


def _preset_choice(key: str, row: dict) -> Choice:
    retention = row["chat_retention_days"]
    memory = "Memory starts on." if row["memory_enabled"] else "Memory starts off."
    return Choice(
        key,
        row["label"],
        f"{row['summary']} Chats are kept for {retention} days. {memory}",
        "You pick retention, memory, and search yourself. Nothing industry-specific is applied.",
        (
            row["summary"],
            f"Audit log kept for {row['audit_retention_years']} years.",
            "Prompt text is not copied into the audit log.",
        ),
        (
            "A preset is a starting point. It is not a compliance certificate.",
            "You still need the directory and the groups named here.",
        ),
        recommended=bool(row["recommended"]),
    )


def _engine_choices(profile: dict) -> list[Choice]:
    nvidia = profile.get("vendor") == "nvidia"
    return [
        Choice(
            "ollama",
            "Ollama",
            "Chat runs as a 4-bit GGUF model on this machine. One or a few people at a time is comfortable.",
            "You lose the simpler CPU and laptop path, and embeddings still need Ollama anyway.",
            ("Works with no NVIDIA GPU.", "A small laptop can run a small model.", "Weights stay in the Ollama volume."),
            ("Several people talking at once will queue.", "A 70B model is not a laptop workload."),
            recommended=not nvidia or profile.get("tier") != "nvidia",
        ),
        Choice(
            "vllm",
            "vLLM",
            "Many people can share one NVIDIA GPU. New turns use the vLLM model after the previous replies finish.",
            "On a machine with no NVIDIA GPU, vLLM is not started.",
            ("Better when the office chats at the same time.", "4-bit AWQ, GPTQ, or bitsandbytes."),
            ("Needs an NVIDIA GPU with a recent compute capability.", "An AMD card stays on Ollama in this package."),
            recommended=profile.get("tier") == "nvidia",
        ),
        Choice(
            "both",
            "Both",
            "Ollama serves embeddings and can still chat. vLLM serves the busy chat model.",
            "You run one engine and use less memory.",
            ("You can switch the chat engine later without deleting weights.",),
            ("Both engines use disk and memory.", "vLLM still needs the NVIDIA GPU."),
        ),
    ]


def _model_choices(profile: dict) -> list[Choice]:
    rows = []
    suggested = profile.get("model") or ""
    for item in profile.get("choices") or []:
        rows.append(
            Choice(
                item["id"],
                item["label"],
                item["if_on"],
                item["if_off"],
                tuple(item["pros"]),
                tuple(item["cons"]),
                recommended=item["id"] == suggested,
            )
        )
    if not rows:
        rows.append(
            Choice(
                suggested or "qwen2.5:3b",
                suggested or "qwen2.5:3b",
                "This is the model new chats use.",
                "You would pick a different size.",
                ("It is in the tested catalog.",),
                ("A larger model is slower on CPU.",),
                recommended=True,
            )
        )
    return rows


def _fit(text: str, width: int) -> str:
    text = " ".join(str(text).split())
    if len(text) <= width:
        return text
    return text[: width - 1] + "…"


def read_key(stream) -> str:
    """One key from a raw terminal, including arrow keys."""
    char = stream.read(1)
    if not char:
        return "quit"
    if char == "\x03":
        return "quit"
    if char in {"q", "Q"}:
        return "quit"
    if char in {"\r", "\n"}:
        return "enter"
    if char == " ":
        return "space"
    if char in {"\x7f", "\b"}:
        return "backspace"
    if char != "\x1b":
        return char
    follow = stream.read(1)
    if follow != "[":
        return "esc"
    arrow = stream.read(1)
    return {"A": "up", "B": "down", "C": "right", "D": "left"}.get(arrow, "esc")


def run_installer(installer: Installer, *, input_stream, output_stream) -> dict:
    import termios
    import tty

    fd = input_stream.fileno()
    old = termios.tcgetattr(fd)
    try:
        tty.setraw(fd)
        while not installer.done:
            output_stream.write("\x1b[2J\x1b[H")
            output_stream.write(installer.render())
            output_stream.flush()
            key = read_key(input_stream)
            if key == "quit":
                raise SystemExit("Installer cancelled. Nothing was changed.")
            installer.handle(key)
    finally:
        termios.tcsetattr(fd, termios.TCSADRAIN, old)
    output_stream.write("\x1b[2J\x1b[H")
    output_stream.write(installer.render())
    output_stream.flush()
    return installer.answers()
