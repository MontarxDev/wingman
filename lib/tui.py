"""Interactive installer for a plain SSH session.

One question per screen. Up and down move the choices. Left goes back.
Right or Enter goes on. The last screen is a review before anything is applied.
Every choice says what you get, what you lose, and two or more honest trade-offs.
No extra Python packages. Re-run it later; saved answers.json is the starting point.
`--classic` on the command line keeps the old line-by-line prompts.
"""

from __future__ import annotations

from dataclasses import dataclass

from lib.models import FINANCE_ROLES, OPEN_ROLES, find_candidate, machine_profile, suggest_defaults, us_company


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
        "us_only": True,
        "role_map": dict(FINANCE_ROLES),
        "network_mode": "airgap",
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
        "us_only": False,
        "role_map": dict(OPEN_ROLES),
        "network_mode": "airgap",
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
        "us_only": False,
        "role_map": dict(OPEN_ROLES),
        "network_mode": "online",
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
        "us_only": False,
        "role_map": dict(OPEN_ROLES),
        "network_mode": "airgap",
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
    hardware: object = None
    step: int = 0
    cursor: int = 0
    done: bool = False
    message: str = ""

    def questions(self) -> list[Section]:
        """One setting per step. The review screen is not a setting.

        vLLM weight questions stay hidden while the engine is Ollama.
        """
        engine = self.values.get("engine") or self.profile.get("engine") or "ollama"
        hidden = {"four_bit", "quant"} if engine == "ollama" else set()
        return [section for section in self.sections if section.kind in {"choice", "text"} and section.id not in hidden]

    def step_count(self) -> int:
        return len(self.questions()) + 1

    def on_review(self) -> bool:
        return self.step >= len(self.questions())

    def current(self) -> Section | None:
        steps = self.questions()
        if self.step < 0 or self.step >= len(steps):
            return None
        return steps[self.step]

    def handle(self, key: str) -> None:
        if key in {"quit"}:
            return
        if self.on_review():
            self._handle_review(key)
            return
        section = self.current()
        if section is None:
            return
        if section.kind == "text":
            self._handle_text(section, key)
            return
        self._handle_choice(section, key)

    def play(self, keys: list[str]) -> None:
        for key in keys:
            if self.done:
                break
            self.handle(key)

    def _handle_choice(self, section: Section, key: str) -> None:
        last = max(0, len(section.choices) - 1)
        if key in {"up", "k"}:
            self.cursor = max(0, self.cursor - 1)
            self._select_cursor(section)
            return
        if key in {"down", "j"}:
            self.cursor = min(last, self.cursor + 1)
            self._select_cursor(section)
            return
        if key in {"space"}:
            self._select_cursor(section)
            return
        if key in {"right", "n", "enter", "return", "next"}:
            self._select_cursor(section)
            self._advance()
            return
        if key in {"left", "b", "back"}:
            self._retreat()

    def _handle_text(self, section: Section, key: str) -> None:
        if key in {"left", "back"}:
            self._retreat()
            return
        if key in {"right", "enter", "return", "next"}:
            self._advance()
            return
        if key == "backspace":
            self.values[section.id] = str(self.values.get(section.id) or "")[:-1]
            return
        if key == "space":
            key = " "
        if len(key) == 1 and key.isprintable() and key not in {"\x1b"}:
            current = str(self.values.get(section.id) or "")
            if len(current) < 80:
                self.values[section.id] = current + key

    def _handle_review(self, key: str) -> None:
        if key in {"left", "b", "back"}:
            self._retreat()
            return
        if key in {"right", "n", "enter", "return", "next"}:
            missing = self._missing()
            if missing:
                self.message = missing
                return
            self.done = True
            self.message = "Ready to install."

    def _advance(self) -> None:
        self.message = ""
        self.step = min(self.step + 1, len(self.questions()))
        self._land()

    def _retreat(self) -> None:
        self.message = ""
        if self.step == 0:
            return
        self.step -= 1
        self._land()

    def _land(self) -> None:
        section = self.current()
        if section is None or section.kind != "choice":
            self.cursor = 0
            return
        selected = self.values.get(section.id)
        for index, choice in enumerate(section.choices):
            if choice.id == selected:
                self.cursor = index
                return
        self.cursor = 0
        self._select_cursor(section)

    def _select_cursor(self, section: Section) -> None:
        if not section.choices:
            return
        self.cursor = max(0, min(self.cursor, len(section.choices) - 1))
        choice = section.choices[self.cursor]
        self.values[section.id] = choice.id
        if section.id == "preset":
            self._apply_preset(choice.id)

    def answers(self) -> dict:
        preset = PRESETS.get(self.values.get("preset") or "", {})
        engine = self.values.get("engine") or self.profile.get("engine") or "ollama"
        model = self.values.get("model") or self.profile.get("model") or "qwen2.5:1.5b"
        groups = preset.get("groups") or ["staff"]
        addons = list(preset.get("addons") or [])
        us_only = bool(preset.get("us_only"))
        role_map = dict(preset.get("role_map") or {})
        if us_only and role_map.get("main"):
            model = role_map["main"]
        if us_only and self.hardware is not None and not getattr(self.hardware, "gpus", ()):
            current = find_candidate(model)
            cores = int(getattr(self.hardware, "cpu_cores", 1) or 1)
            if current is None or not us_company(current) or (cores <= 2 and current.params_b > 1.5):
                fitted = suggest_defaults(self.hardware, self.profile, us_only=True)
                if fitted.get("model"):
                    model = fitted["model"]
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
            "memory_enabled": self.values.get("memory") == "on",
            "memory_user_toggle": True if self.values.get("memory") == "on" else bool(preset.get("memory_user_toggle", True)),
            "storage_root": storage,
            "four_bit": self.values.get("four_bit", "on") != "off",
            "vllm_quant": "none" if self.values.get("four_bit") == "off" else (self.values.get("quant") or "awq"),
            "tier": self.profile.get("tier") or "",
            "us_only": us_only,
            "role_map": role_map,
            "network_mode": self.values.get("network") or preset.get("network_mode") or "airgap",
        }

    def render(self, width: int = 78) -> str:
        hardware = self.profile.get("hardware_line") or "Hardware not read yet."
        number = min(self.step, self.step_count() - 1) + 1
        lines = [
            _fit("Wingman setup", width),
            *_wrap_segments(hardware, width),
            _fit(f"Step {number} of {self.step_count()}", width),
            "─" * width,
        ]
        section = None
        if self.on_review():
            lines.extend(self._render_review(width))
        else:
            section = self.current()
            if section is not None and section.kind == "text":
                lines.extend(self._render_text(section, width))
            elif section is not None:
                lines.extend(self._render_choice(section, width))
        if self.message:
            lines.append(_fit(self.message, width))
        lines.append("─" * width)
        if self.on_review():
            lines.extend(_wrap("Left back. Right or Enter installs. Esc quits.", width))
        elif section is not None and section.kind == "choice":
            lines.extend(_wrap("Up/Down choose. Left back. Right or Enter next. Esc quits.", width))
        else:
            lines.extend(_wrap("Left back. Right or Enter next. Esc quits.", width))
        return "\r\n".join(lines) + "\r\n"

    def _render_choice(self, section: Section, width: int) -> list[str]:
        self.cursor = max(0, min(self.cursor, max(0, len(section.choices) - 1)))
        lines = [_fit(section.title, width)]
        if section.help_text:
            lines.extend(_wrap(section.help_text, width))
        for index, choice in enumerate(section.choices):
            mark = ">" if index == self.cursor else " "
            badge = "   Recommended for most" if choice.recommended else ""
            lines.extend(_wrap(f"{mark} {choice.label}{badge}", width))
        if section.id == "engine":
            note = self.profile.get("docling_note") or ""
            if note:
                lines.extend(_wrap(note, width))
        lines.extend(self._explain(section.choices[self.cursor], width))
        return lines

    def _render_text(self, section: Section, width: int) -> list[str]:
        shown = self.values.get(section.id) or ""
        lines = [
            _fit(section.title, width),
            "",
            *_wrap(section.help_text, width),
            "",
            _fit(f"> {shown}_", width),
        ]
        return lines

    def _render_review(self, width: int) -> list[str]:
        lines = [
            _fit("Review", width),
            "",
            _fit("Nothing is installed until you press Right or Enter.", width),
            "",
        ]
        labels = {section.id: section.title for section in self.questions()}
        for section in self.questions():
            value = self.values.get(section.id, "")
            if section.kind == "choice":
                match = next((choice.label for choice in section.choices if choice.id == value), value)
                shown = match
            else:
                shown = value or "(blank)"
            lines.append(_fit(f"  {labels[section.id]}: {shown}", width))
        lines.append("")
        lines.append(_fit("Left returns to the last question. Right installs these settings.", width))
        return lines

    def _explain(self, choice: Choice, width: int) -> list[str]:
        block: list[str] = []
        block.extend(_wrap(f"If on: {choice.if_on}", width))
        block.extend(_wrap(f"If off: {choice.if_off}", width))
        for line in choice.pros:
            block.extend(_wrap(f"+ {line}", width))
        for line in choice.cons:
            block.extend(_wrap(f"- {line}", width))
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
        self.values["us_only"] = bool(preset.get("us_only"))
        self.values["network"] = preset.get("network_mode") or "airgap"
        if preset.get("us_only") and preset.get("role_map"):
            self.values["model"] = preset["role_map"]["main"]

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
        "network": existing.get("network_mode") or PRESETS.get(existing.get("preset") or "schools", {}).get("network_mode") or "airgap",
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
            "A preset fills retention and memory. Change any line later.",
        ),
        _choice_section(
            "engine",
            "Chat engine",
            _engine_choices(profile),
            "Ollama is the usual engine. vLLM needs an NVIDIA GPU.",
        ),
        _choice_section(
            "network",
            "Network mode",
            [
                Choice(
                    "airgap",
                    "Air-gapped",
                    "Outbound traffic stays blocked except DNS, time, the directory, the log server, and backup.",
                    "Catalog refresh and model downloads stay off until an admin opens a window.",
                    ("Finance and schools start here.", "A reboot closes a temporary window."),
                    ("New models are not downloaded while this is on.",),
                    recommended=True,
                ),
                Choice(
                    "online",
                    "Online, allowlist only",
                    "Package mirrors, the catalog, and virus updates are allowed. The model hub is reached only by Wingman's downloader.",
                    "The server is not open to the rest of the internet.",
                    ("Small business starts here.", "Nothing is allowed that is not on the list."),
                    ("Model downloads stop again if an admin switches back to air-gap.",),
                ),
            ],
            "One choice. Admins can change it later with a confirmation.",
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
    installer = Installer(sections=sections, values=values, profile=profile, hardware=hardware)
    installer._land()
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
                suggested or "qwen2.5:1.5b",
                suggested or "qwen2.5:1.5b",
                "This is the model new chats use.",
                "You would pick a different size.",
                ("It is in the tested catalog.",),
                ("A larger model is slower on CPU.",),
                recommended=True,
            )
        )
    return rows


def _wrap_segments(text: str, width: int) -> list[str]:
    """Break a hardware line on the dot between facts, not inside one fact."""
    parts = [part.strip() for part in str(text).split("·")]
    parts = [part for part in parts if part]
    if len(parts) < 2:
        return _wrap(text, width)
    lines: list[str] = []
    current = ""
    limit = max(8, width)
    for part in parts:
        trial = part if not current else f"{current} · {part}"
        if len(trial) <= limit:
            current = trial
            continue
        if current:
            lines.append(current)
        current = part
    if current:
        lines.append(current)
    return lines or [""]


def _wrap(text: str, width: int) -> list[str]:
    words = str(text).split()
    if not words:
        return [""]
    lines: list[str] = []
    current = ""
    for word in words:
        trial = word if not current else current + " " + word
        if len(trial) <= max(8, width):
            current = trial
            continue
        if current:
            lines.append(current)
        current = word
    if current:
        lines.append(current)
    return lines


def _fit(text: str, width: int) -> str:
    return _wrap(text, width)[0]


def read_key(stream) -> str:
    """One key from a raw terminal, including arrow keys."""
    char = stream.read(1)
    if not char:
        return "quit"
    if char == "\x03":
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


class RawTerminalError(Exception):
    """Raw mode failed. The caller should ask with ordinary prompts."""


def run_installer(installer: Installer, *, input_stream, output_stream) -> dict:
    import termios
    import tty

    try:
        fd = input_stream.fileno()
        old = termios.tcgetattr(fd)
    except OSError as exc:
        raise RawTerminalError("The terminal is not in the foreground.") from exc
    try:
        tty.setraw(fd)
    except OSError as exc:
        raise RawTerminalError("The terminal is not in the foreground.") from exc
    try:
        while not installer.done:
            output_stream.write("\x1b[2J\x1b[H")
            output_stream.write(installer.render())
            output_stream.flush()
            key = read_key(input_stream)
            if key in {"quit", "esc"}:
                output_stream.write("\r\nCancel setup? Press Esc or Ctrl-C again to quit. Any other key continues.\r\n")
                output_stream.flush()
                again = read_key(input_stream)
                if again in {"quit", "esc"}:
                    raise SystemExit("Installer cancelled. Nothing was changed.")
                continue
            installer.handle(key)
    finally:
        try:
            termios.tcsetattr(fd, termios.TCSADRAIN, old)
        except OSError:
            pass
    output_stream.write("\x1b[2J\x1b[H")
    output_stream.write(installer.render())
    output_stream.flush()
    return installer.answers()
