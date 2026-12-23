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

    CTX = {"hosts": [
        {"ip": "10.0.0.1", "hostname": "dc01", "os": "Linux", "access": "root",
         "services": [{"port": 445, "name": "smb", "product": "Samba", "version": "4.6"}]},
        {"ip": "10.0.0.2", "services": [{"port": 21, "name": "ftp"}]}],
        "suggested": ["enum4linux -a 10.0.0.1", "Try anonymous login on 10.0.0.2"]}

    def enrich(self, notes):
        b = OllamaBackend(endpoint="http://localhost:11434")
        text = notes if isinstance(notes, str) else json.dumps(
            {"notes": [{"target": t, "step": s, "reason": "r"} for t, s in notes]})
        b._generate = lambda prompt, schema: text
        return [n.text for n in b.enrich(self.CTX)], b.error

    def test_non_local_endpoint_sends_nothing(self):
        b = OllamaBackend(endpoint="http://10.9.9.9:11434")
        b._generate = lambda *a: (_ for _ in ()).throw(AssertionError("must not call"))
        self.assertEqual(b.enrich(self.CTX), [])

    def test_note_names_its_target_and_asks_to_verify(self):
        step = "compare the share backups with the files in the FTP root"
        texts, error = self.enrich([("10.0.0.1:445/smb", step)])
        self.assertEqual((texts, error), (["10.0.0.1:445/smb: " + step], ""))
        note, = ollama._parse(json.dumps({"notes": [{"target": "10.0.0.1", "step": step}]}), ["10.0.0.1"], [])
        self.assertIn("verify before acting", note.why)

    def test_first_real_run_would_be_filtered(self):
        # le cinque note vere di qwen2.5:7b con le prime istruzioni: tre non dicevano niente
        real = ["scan for open ports using Nmap", "review SSH configuration for potential vulnerabilities",
                "check for Apache configuration misconfigurations", "test Samba shares for writable directories",
                "enumerate users and groups on the Linux host"]
        self.assertEqual(self.enrich([("10.0.0.1", s) for s in real])[0],
                         [f"10.0.0.1: {s}" for s in real[3:]])

    def test_unknown_target_repeats_and_duplicates_are_dropped(self):
        new = "mount the backups share read-only and look for config files"
        texts, _ = self.enrich([("10.0.0.99", new), ("10.0.0.1", "run enum4linux -a 10.0.0.1"),
                                ("10.0.0.1:445/smb", new), ("10.0.0.1", new), ("10.0.0.1", "")])
        self.assertEqual(texts, ["10.0.0.1:445/smb: " + new])

    def test_summary_includes_finding_detail(self):
        # il dettaglio del finding (account, share, percorsi) e' dove sta il filo da seguire
        ctx = {"hosts": [], "findings": [
            {"severity": "low", "title": "SMB users",
             "detail": "Accounts visible via SMB: administrator, guest, svc_backup."}]}
        self.assertIn("svc_backup", ollama._summarize(ctx))

    def test_command_shaped_notes_are_dropped(self):
        # una nota deve descrivere un collegamento a parole, non una riga di comando
        link = "the backups share on 10.0.0.1 may hold files for the FTP host"
        cmds = ["netstat -tuln | grep 22", "nmap --script ssh-hostkey 10.0.0.1"]
        texts, _ = self.enrich([("10.0.0.1:445/smb", link)] + [("10.0.0.1", c) for c in cmds])
        self.assertEqual(texts, ["10.0.0.1:445/smb: " + link])

    def test_control_characters_do_not_reach_the_terminal(self):
        texts, _ = self.enrich([("10.0.0.1", "read \x1b[2Jthe\nbanner of the backup service")])
        self.assertNotIn("\x1b", texts[0])
        self.assertNotIn("\n", texts[0])

    def test_unusable_answers_never_raise(self):
        for text in ("", "not json", "[]", "{}", '{"notes": "x"}', '{"notes": [1, null]}', '{"notes": []}'):
            with self.subTest(text=text):
                texts, error = self.enrich(text)
                self.assertEqual(texts, [])
                self.assertIn("nothing to add", error)

    def test_schema_only_allows_known_targets(self):
        targets = ollama._targets(self.CTX)
        self.assertEqual(targets, ["10.0.0.1", "10.0.0.1:445/smb", "10.0.0.2", "10.0.0.2:21/ftp"])
        self.assertEqual(ollama._schema(targets)["properties"]["notes"]["items"]["properties"]["target"]["enum"], targets)

    def test_prompt_carries_state_and_suggested_steps(self):
        prompt = ollama._prompt(self.CTX)
        for part in ("dc01; Linux; access: root", "445/smb Samba 4.6", "- enum4linux -a 10.0.0.1"):
            self.assertIn(part, prompt)


ANSWER = json.dumps({"notes": [{"target": "10.0.0.1:80/http", "step": "look at /server-status without a login", "reason": "Apache"}]})


class _FakeOllama(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        self.server.body = body
        known = body["model"] == "ok"
        data = json.dumps({"response": ANSWER} if known else {"error": "x"}).encode()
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
            self.assertEqual([n.text for n in b.enrich(self.CTX)], ["10.0.0.1:80/http: look at /server-status without a login"])
        self.assertEqual(b.error, "")
        self.assertIn("80/http Apache httpd 2.4.49", self.srv.body["prompt"])
        self.assertEqual(self.srv.body["options"]["temperature"], 0)
        self.assertEqual(self.srv.body["format"]["required"], ["notes"])

    def test_failures_say_why(self):
        b = OllamaBackend(model="qwen2.5:7b", endpoint=self.url)
        self.assertEqual(b.enrich(self.CTX), [])
        self.assertIn("ollama pull qwen2.5:7b", b.error)
        b = OllamaBackend(endpoint="http://127.0.0.1:9")
        self.assertEqual(b.enrich(self.CTX), [])
        self.assertIn("not reachable", b.error)


if __name__ == "__main__":
    unittest.main()
