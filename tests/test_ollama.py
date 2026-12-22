"""P6: backend LLM locale (Ollama). Niente demone nei test: si prova la logica
(air-gapped, parsing) con _generate sostituito, e la degradazione a vuoto (R2)."""

import unittest

from lanterna.llm import ollama
from lanterna.llm.ollama import OllamaBackend


class OllamaUnitTests(unittest.TestCase):
    def test_is_local_guard(self):
        self.assertTrue(ollama._is_local("http://localhost:11434"))
        self.assertTrue(ollama._is_local("http://127.0.0.1:11434"))
        self.assertFalse(ollama._is_local("http://192.168.1.50:11434"))
        self.assertFalse(ollama._is_local("https://api.example.com"))

    def test_summary_lists_hosts(self):
        ctx = {"hosts": [{"ip": "10.0.0.1", "os": "Linux",
                          "services": [{"port": 445, "name": "smb", "version": "4.6"}]}],
               "findings": [{"severity": "high", "title": "Thing"}]}
        s = ollama._summarize(ctx)
        self.assertIn("10.0.0.1", s)
        self.assertIn("445", s)
        self.assertIn("Thing", s)

    def test_parse_strips_bullets_and_caps(self):
        text = "\n".join(["- step one", "2) step two", "", "* step three"] + [f"x{i}" for i in range(10)])
        notes = ollama._parse(text)
        self.assertLessEqual(len(notes), 6)
        self.assertEqual(notes[0].text, "step one")
        self.assertEqual(notes[1].text, "step two")
        self.assertTrue(all(n.why for n in notes))   # ogni nota ha un 'why' (verify)

    def test_non_local_endpoint_sends_nothing(self):
        b = OllamaBackend(endpoint="http://10.9.9.9:11434")
        # non deve nemmeno tentare: torna [] per il guard air-gapped
        b._generate = lambda prompt: (_ for _ in ()).throw(AssertionError("must not call"))
        self.assertEqual(b.enrich({"hosts": []}), [])

    def test_enrich_parses_generated_text(self):
        b = OllamaBackend(endpoint="http://localhost:11434")
        b._generate = lambda prompt: "check SMB signing\nenumerate users via RID cycling"
        notes = b.enrich({"hosts": [{"ip": "10.0.0.1", "services": []}]})
        self.assertEqual(len(notes), 2)
        self.assertEqual(notes[0].text, "check SMB signing")

    def test_enrich_empty_generation_is_empty(self):
        b = OllamaBackend(endpoint="http://localhost:11434")
        b._generate = lambda prompt: ""
        self.assertEqual(b.enrich({"hosts": []}), [])


if __name__ == "__main__":
    unittest.main()
