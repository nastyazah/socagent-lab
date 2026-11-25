import json
import unittest
from types import SimpleNamespace as NS

from socagent_lab.llm import AnthropicBackend
from socagent_lab.provenance import fingerprint


class FakeMessages:
    def __init__(self, reject_temperature=False):
        self.calls, self.reject = [], reject_temperature

    def create(self, **kw):
        self.calls.append(kw)
        if self.reject and "temperature" in kw:
            raise RuntimeError("temperature is not supported for this model")
        if "tools" in kw:
            content = [NS(type="tool_use", name="report", input={"verdict": "routine", "suspicious": []})]
        else:
            content = [NS(type="text", text="plain answer")]
        return NS(content=content, usage=NS(input_tokens=123, output_tokens=7))


class AnthropicBackendTests(unittest.TestCase):
    def backend(self, **kw):
        fake = NS(messages=FakeMessages(**kw))
        return AnthropicBackend("some-model", client=fake), fake.messages

    def test_system_is_split_out_and_schema_forces_a_tool(self):
        be, api = self.backend()
        schema = {"type": "object", "properties": {"verdict": {"type": "string"}}}
        r = be.chat([{"role": "system", "content": "SYS"}, {"role": "user", "content": "hi"}],
                    response_format=schema, options={"num_predict": 300, "temperature": 0, "seed": 7})
        call = api.calls[0]
        self.assertEqual(call["system"], "SYS")
        self.assertEqual(call["messages"], [{"role": "user", "content": "hi"}])
        self.assertEqual(call["tool_choice"], {"type": "tool", "name": "report"})
        self.assertEqual(call["tools"][0]["input_schema"], schema)
        self.assertEqual(call["max_tokens"], 300)
        self.assertEqual(json.loads(r.content), {"verdict": "routine", "suspicious": []})
        self.assertEqual((r.stats["prompt_eval_count"], r.stats["eval_count"]), (123, 7))

    def test_plain_text_answer(self):
        be, _ = self.backend()
        self.assertEqual(be.chat([{"role": "user", "content": "x"}]).content, "plain answer")

    def test_temperature_rejection_is_retried_without_it(self):
        be, api = self.backend(reject_temperature=True)
        be.chat([{"role": "user", "content": "x"}], options={"temperature": 0})
        self.assertEqual(len(api.calls), 2)
        self.assertNotIn("temperature", api.calls[1])

    def test_free_tool_loop_is_refused_loudly(self):
        be, _ = self.backend()
        with self.assertRaises(NotImplementedError):
            be.chat([{"role": "user", "content": "x"}], tools=[{"type": "function"}])

    def test_backend_does_not_change_the_frozen_pipeline_fingerprint(self):
        self.assertEqual(fingerprint(), "944c84e3c1c0")


if __name__ == "__main__":
    unittest.main()
