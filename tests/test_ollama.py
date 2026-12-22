"""P6: backend LLM locale (Ollama). Niente demone nei test: si prova la logica
(air-gapped, parsing) con _generate sostituito, e la degradazione a vuoto (R2)."""

import http.server
import json
import os
import threading
import unittest
from unittest import mock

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

    def test_parse_keeps_a_leading_ip(self):
        notes = ollama._parse("1. 10.10.10.5: check SMB signing\n10.10.10.9 runs an old FTP")
        self.assertEqual([n.text for n in notes],
                         ["10.10.10.5: check SMB signing", "10.10.10.9 runs an old FTP"])


class _FakeOllama(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.prompt = body["prompt"]
        known = body["model"] == "ok"
        data = json.dumps({"response": "- check SMB signing"} if known else {"error": "x"}).encode()
        self.send_response(200 if known else 404)
        self.end_headers()
        self.wfile.write(data)

    def log_message(self, *args):
        pass


class OllamaHttpTests(unittest.TestCase):
    def setUp(self):
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), _FakeOllama)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(self.srv.server_close)
        self.addCleanup(self.srv.shutdown)
        self.url = f"http://127.0.0.1:{self.srv.server_port}"

    CTX = {"hosts": [{"ip": "10.0.0.1", "services": [
        {"port": 80, "name": "http", "product": "Apache httpd", "version": "2.4.49"}]}]}

    def test_real_request_ignores_the_proxy(self):
        # con un proxy impostato i dati dell'ingaggio uscirebbero dalla macchina
        with mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:9", "no_proxy": ""}):
            b = OllamaBackend(model="ok", endpoint=self.url)
            self.assertEqual([n.text for n in b.enrich(self.CTX)], ["check SMB signing"])
        self.assertEqual(b.error, "")
        self.assertIn("80/http Apache httpd 2.4.49", self.srv.prompt)

    def test_failures_say_why(self):
        b = OllamaBackend(model="qwen2.5:7b", endpoint=self.url)
        self.assertEqual(b.enrich(self.CTX), [])
        self.assertIn("ollama pull qwen2.5:7b", b.error)
        b = OllamaBackend(endpoint="http://127.0.0.1:9")
        self.assertEqual(b.enrich(self.CTX), [])
        self.assertIn("not reachable", b.error)


if __name__ == "__main__":
    unittest.main()
