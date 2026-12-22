import io
import unittest

from lanterna.llm.base import AiNote, LLMBackend
from lanterna.llm.factory import make_backend
from lanterna.llm.null import NullBackend


class LlmTests(unittest.TestCase):
    def test_default_is_null_and_returns_nothing(self):
        b = make_backend("none")
        self.assertIsInstance(b, NullBackend)
        self.assertEqual(b.enrich({"hosts": []}), [])

    def test_unknown_backend_falls_back_to_null(self):
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            b = make_backend("does-not-exist")
        self.assertIsInstance(b, NullBackend)

    def test_ollama_implemented_and_safe_without_daemon(self):
        # ollama e' implementato; senza demone in ascolto enrich degrada a [] (R2)
        b = make_backend("ollama")
        self.assertTrue(b.implemented)
        self.assertEqual(b.enrich({"hosts": []}), [])

    def test_api_backend_is_stub(self):
        import contextlib
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            b = make_backend("api")
        self.assertFalse(b.implemented)
        self.assertEqual(b.enrich({"hosts": []}), [])  # non rompe mai (R2)
        self.assertIn("stub", err.getvalue())

    def test_base_interface_requires_enrich(self):
        with self.assertRaises(NotImplementedError):
            LLMBackend().enrich({})

    def test_ainote_shape(self):
        n = AiNote(text="consider X", why="because Y")
        self.assertEqual(n.text, "consider X")
        self.assertEqual(n.why, "because Y")


if __name__ == "__main__":
    unittest.main()
