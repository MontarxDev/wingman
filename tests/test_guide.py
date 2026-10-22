"""Plain-language help shared by the wizard and `localdesk help`."""

import argparse
import sys
import unittest
from io import StringIO
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from lib.cli import cmd_help
from lib.guide import TOPICS, all_options, find_topic, render_index, render_topic
from lib.models import CATALOG

ROOT = Path(__file__).resolve().parents[1]
WIZARD = ROOT / "share" / "wizard" / "index.html"

REQUIRED = (
    "welcome",
    "hardware",
    "engine",
    "quantization",
    "users",
    "vision",
    "model-picker",
    "organization",
    "branding",
    "break-glass",
    "sign-in",
    "entra",
    "ldap",
    "sessions",
    "groups",
    "m365",
    "copilot",
    "docling",
    "code-runner",
    "laya",
    "searxng",
    "n8n",
    "domain",
    "review",
    "clamav",
    "restic",
    "kuma",
    "reranker",
    "updates",
    "luks",
    "offbox",
    "content-log",
    "retention",
    "alerts",
    "reboot",
    "tls-source",
)


def _blob(topic_id: str) -> str:
    topic = find_topic(topic_id)
    assert topic is not None
    return " ".join((topic.what, topic.when, topic.tip, topic.more)).lower()


class GuideTests(unittest.TestCase):
    def test_every_step_has_the_four_parts(self):
        ids = [topic.id for topic in TOPICS]
        self.assertEqual(ids, list(REQUIRED))
        for topic in TOPICS:
            for field in (topic.what, topic.when, topic.tip, topic.more):
                self.assertGreater(len(field.split()), 4, topic.id)

    def test_required_subjects_are_in_plain_language(self):
        engine = _blob("engine")
        self.assertIn("ollama", engine)
        self.assertIn("vllm", engine)
        self.assertIn("same time", engine)
        self.assertIn("later", engine)
        quant = _blob("quantization")
        self.assertIn("4-bit", quant)
        self.assertIn("gguf", quant)
        self.assertIn("awq", quant)
        self.assertIn("gptq", quant)
        picker = _blob("model-picker")
        self.assertIn("tool", picker)
        self.assertIn("32,000", picker)
        self.assertIn("docling", _blob("docling"))
        self.assertIn("optical character recognition", _blob("docling"))
        self.assertIn("scan", _blob("docling"))
        self.assertIn("sandbox", _blob("code-runner"))
        self.assertIn("internet", _blob("code-runner"))
        self.assertIn("off unless", _blob("laya"))
        self.assertIn("cost", _blob("laya"))
        self.assertIn("off by default", _blob("searxng"))
        self.assertIn("leave the building", _blob("searxng"))
        self.assertIn("127.0.0.1", _blob("n8n"))
        self.assertIn("license", _blob("n8n"))
        self.assertIn("experimental", _blob("laya"))
        self.assertIn("before", _blob("clamav"))
        self.assertIn("encrypted", _blob("restic"))
        self.assertIn("127.0.0.1", _blob("kuma"))
        sign_in = _blob("sign-in")
        self.assertIn("entra", sign_in)
        self.assertIn("active directory", sign_in)
        groups = _blob("groups")
        self.assertIn("denied", groups)
        self.assertIn("only by people in that group", groups)
        mail = _blob("m365")
        self.assertIn("own", mail)
        self.assertIn("outlook", mail)
        self.assertIn("sharepoint", mail)
        self.assertIn("work or school", mail)
        self.assertIn("personal outlook.com", mail)
        self.assertIn("cuda", _blob("docling"))
        domain = _blob("domain")
        self.assertIn("https", domain)
        self.assertIn("certificate", domain)

    def test_aliases_and_cli_rendering(self):
        self.assertEqual(find_topic("vllm").id, "engine")
        self.assertEqual(find_topic("ollama").id, "engine")
        self.assertEqual(find_topic("active-directory").id, "ldap")
        self.assertIsNone(find_topic("nope"))
        text = render_topic("quantization")
        self.assertIn("What is this?", text)
        self.assertIn("When to pick it", text)
        self.assertIn("Tip", text)
        self.assertIn("Learn more", text)
        self.assertIn("Pros", text)
        self.assertIn("Cons", text)
        engine = render_topic("engine")
        self.assertIn("Recommended for most", engine)
        self.assertIn("Ollama", engine)
        self.assertIn("vLLM", engine)
        model = render_topic("qwen2.5:7b")
        self.assertIn("Pros", model)
        self.assertIn("Cons", model)
        self.assertIn("Recommended for most", model)
        index = render_index()
        self.assertIn("localdesk help <topic>", index)
        self.assertIn("docling", index)

        buf = StringIO()
        with redirect_stdout(buf):
            cmd_help(argparse.Namespace(topic=None))
        self.assertIn("searxng", buf.getvalue())

        buf = StringIO()
        with redirect_stdout(buf):
            cmd_help(argparse.Namespace(topic="entra"))
        self.assertIn("Microsoft Entra ID", buf.getvalue())
        self.assertIn("What is this?", buf.getvalue())

        buf = StringIO()
        with redirect_stdout(buf):
            with self.assertRaises(SystemExit):
                cmd_help(argparse.Namespace(topic="not-a-topic"))
        self.assertIn("docling", buf.getvalue())

    def test_wizard_has_a_slot_for_every_topic(self):
        html = WIZARD.read_text()
        for topic_id in REQUIRED:
            self.assertIn(f'data-guide="{topic_id}"', html)
        self.assertIn("fillGuides", html)
        self.assertIn("paintRejected", html)
        self.assertNotIn("innerHTML", html)
        self.assertIn('id="model-tradeoff"', html)
        self.assertIn("tradeoffCard", html)

    def test_every_option_has_pros_and_cons(self):
        options = all_options()
        self.assertGreater(len(options), 20)
        ids = [option.id for option in options]
        self.assertEqual(len(ids), len(set(ids)))
        for option in options:
            self.assertGreaterEqual(len(option.pros), 2, option.id)
            self.assertLessEqual(len(option.pros), 4, option.id)
            self.assertGreaterEqual(len(option.cons), 2, option.id)
            self.assertLessEqual(len(option.cons), 4, option.id)
            for line in option.pros + option.cons:
                self.assertTrue(line.strip(), option.id)
                self.assertGreater(len(line.split()), 3, option.id)
        catalog_ids = {candidate.id for candidate in CATALOG}
        self.assertTrue(catalog_ids <= set(ids))
        for topic in TOPICS:
            if topic.id == "model-picker":
                continue
            self.assertTrue(topic.options, topic.id)
        self.assertIn("Recommended for most", render_topic("entra"))
        self.assertIn("Pros", render_topic("clamav"))
        self.assertIn("Cons", render_topic("restic"))
