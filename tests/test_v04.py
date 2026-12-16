"""v0.4.0: compound-field decomposition, so a field that is both noisy and
user-specific (a signed URL, for example) can still be checked part by part
instead of being dropped whole. Found as a real limit while testing NoiseDiff
against NoisyLab's /profile/picture endpoint (see examples/noisylab)."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from noisediff.normalize import flatten  # noqa: E402
from noisediff.noise import learn_json  # noqa: E402
from noisediff.differ import diff_json  # noqa: E402
from noisediff.classify import classify, LIKELY_BOLA  # noqa: E402


class TestUrlDecomposition(unittest.TestCase):
    def test_flatten_splits_a_url_into_parts(self):
        flat = flatten({"url": "https://cdn.example.test/u/u1/avatar.jpg?sig=abc&exp=123"})
        self.assertEqual(flat["$.url"], "https://cdn.example.test/u/u1/avatar.jpg?sig=abc&exp=123")
        self.assertEqual(flat["$.url~scheme"], "https")
        self.assertEqual(flat["$.url~host"], "cdn.example.test")
        self.assertEqual(flat["$.url~path.0"], "u")
        self.assertEqual(flat["$.url~path.1"], "u1")
        self.assertEqual(flat["$.url~path.2"], "avatar.jpg")
        self.assertEqual(flat["$.url~query.sig"], "abc")
        self.assertEqual(flat["$.url~query.exp"], "123")

    def test_non_url_strings_are_not_decomposed(self):
        flat = flatten({"name": "Alice", "note": "see /help for more"})
        self.assertNotIn("$.name~path.0", flat)
        # a leading "/" does get inspected (could be a path), but with nothing
        # resembling a query string or further structure it just yields itself
        self.assertEqual(flat["$.note"], "see /help for more")

    def test_path_positions_do_not_collide_under_wildcarding(self):
        # path.0 and path.1 must stay distinct noise-learning entries; the old
        # bracket style ("path[0]", "path[1]") would both wildcard to
        # "path[*]" and silently merge two different pieces of data.
        flat = flatten({"url": "https://cdn.example.test/u/u1/x.jpg?sig=a"})
        self.assertNotEqual(flat["$.url~path.0"], flat["$.url~path.1"])
        from noisediff.normalize import wildcard
        self.assertNotEqual(wildcard("$.url~path.0"), wildcard("$.url~path.1"))


class TestCompoundNoisyFieldCatchesALeak(unittest.TestCase):
    """The exact NoisyLab /profile/picture vs /profile/picture/buggy scenario."""

    def setUp(self):
        owner_calls = [
            f"https://cdn.noisylab.test/u/u1/avatar.jpg?sig=aaa{i}&exp=100{i}"
            for i in range(4)
        ]
        self.baselines = [flatten({"url": u}) for u in owner_calls]
        self.volatile = learn_json(self.baselines)
        self.owner_flat = self.baselines[0]

    def test_noise_is_still_learned_for_the_random_parts(self):
        self.assertIn("$.url", self.volatile)
        self.assertIn("$.url~query.sig", self.volatile)
        self.assertIn("$.url~query.exp", self.volatile)

    def test_the_stable_path_segment_is_not_learned_as_noise(self):
        self.assertNotIn("$.url~path.1", self.volatile)

    def test_a_leak_hidden_inside_a_noisy_field_is_now_caught(self):
        # Bug: the "other" user's URL still embeds the owner's id ("u1").
        other_flat = flatten({"url": "https://cdn.noisylab.test/u/u1/avatar.jpg?sig=bbb0&exp=2000"})
        d = diff_json(self.owner_flat, other_flat, self.volatile)
        verdict, _ = classify(200, 200, d)
        self.assertEqual(verdict, LIKELY_BOLA)
        self.assertIn(("$.url~path.1", "u1"), d.same)

    def test_correctly_scoped_response_is_not_flagged_as_bola(self):
        # No bug: the other user's URL embeds their OWN id ("u2").
        other_flat = flatten({"url": "https://cdn.noisylab.test/u/u2/avatar.jpg?sig=ccc0&exp=3000"})
        d = diff_json(self.owner_flat, other_flat, self.volatile)
        verdict, _ = classify(200, 200, d)
        self.assertNotEqual(verdict, LIKELY_BOLA)
        self.assertIn(("$.url~path.1", "u1", "u2"), d.changed)


if __name__ == "__main__":
    unittest.main()
