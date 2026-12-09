"""Tests for nemesiis_logscan.py. Run: python3 -m unittest discover -s tests"""
import csv
import io
import json
import os
import sys
import tempfile
import unittest
from collections import Counter
from contextlib import redirect_stdout

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nemesiis_logscan as L  # noqa: E402

W3C_HEADER = ("#Fields: date time s-ip cs-method cs-uri-stem cs-uri-query s-port "
              "cs-username c-ip cs(User-Agent) cs(Referer) sc-status sc-substatus "
              "sc-win32-status sc-bytes cs-bytes time-taken")
HTTPERR_HEADER = ("#Fields: date time c-ip c-port s-ip s-port cs-version cs-method "
                  "cs-uri streamid streamid_ex sc-status s-siteid s-reason "
                  "s-queuename transport")


def w3c_line(stem, query="-", status="404", sc_bytes="1406", took="42"):
    return (f"2026-12-09 11:43:27 10.0.0.4 GET {stem} {query} 80 - 203.0.113.10 "
            f"curl/8.23.0 - {status} 0 2 {sc_bytes} 98 {took}")


def httperr_line(uri, status="400", reason="URL"):
    return (f"2026-12-09 11:43:27 203.0.113.10 19370 10.0.0.4 80 HTTP/1.1 GET {uri} "
            f"- - {status} - {reason} - TCP")


def scan_text(text, header=W3C_HEADER):
    """Write a small log with a #Fields header, scan it, return (hits, counters)."""
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "u_ex.log")
        with open(path, "w", encoding="utf-8", newline="") as fh:
            fh.write("#Software: Microsoft Internet Information Services 10.0\n"
                     "#Version: 1.0\n" + header + "\n" + text + "\n")
        hits = []
        counters = {"by_ip": Counter(), "by_sev": Counter(),
                    "by_status": Counter(), "undated": 0}
        L.scan_file(path, hits, counters)
        return hits, counters


class StemQuestionMark(unittest.TestCase):
    def test_gadget_b_as_logged(self):
        sev, sig = L.analyse("/p/?\\..\\..", "q=1")
        self.assertEqual(sev, 2)
        self.assertIn("stem_question_mark", sig)

    def test_alone_is_likely(self):
        sev, sig = L.analyse("/p/?x", "q=1")
        self.assertEqual((sev, sig), (2, ["stem_question_mark"]))

    def test_encoded_variant_of_gadget_b(self):
        # lab row: /p/?%5c..%  query c..?q=1
        sev, sig = L.analyse("/p/?%5c..%", "c..?q=1")
        self.assertEqual(sev, 2)
        self.assertIn("stem_question_mark", sig)

    def test_normal_query_does_not_fire(self):
        self.assertEqual(L.analyse("/search", "q=a?b"), (0, []))

    def test_httperr_rows_never_fire(self):
        self.assertEqual(L.analyse("/search", "q=1", w3c=False), (0, []))
        self.assertNotIn("stem_question_mark", L.analyse("/p/?x", "q", w3c=False)[1])

    def test_scan_file_w3c_row(self):
        hits, c = scan_text(w3c_line("/p/?\\..\\..", "q=1", took="295", sc_bytes="2140"))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], 2)
        self.assertIn("stem_question_mark", hits[0]["signals"])
        self.assertEqual(hits[0]["time_taken"], "295")
        self.assertEqual(hits[0]["sc_bytes"], "2140")

    def test_scan_file_httperr_splits_cs_uri_without_firing(self):
        hits, _ = scan_text(httperr_line("/search?q=1"), HTTPERR_HEADER)
        self.assertEqual(hits, [])
        # a `?` inside the path part of cs-uri is the first `?`: it is the split
        hits, _ = scan_text(httperr_line("/p/?\\..\\..?q=1"), HTTPERR_HEADER)
        self.assertEqual(len(hits), 1)
        self.assertNotIn("stem_question_mark", hits[0]["signals"])
        self.assertEqual(hits[0]["severity"], 1)  # backslash_dotdot alone


class FieldTruncated(unittest.TestCase):
    def test_query_truncation_marker(self):
        sev, sig = L.analyse("/a", "...")
        self.assertEqual((sev, sig), (1, ["field_truncated"]))

    def test_stem_truncation_marker(self):
        sev, sig = L.analyse("...", "-")
        self.assertEqual((sev, sig), (1, ["field_truncated"]))

    def test_memory_disclosure_row(self):
        sev, sig = L.analyse("/?+", "...")
        self.assertEqual(sev, 2)
        self.assertIn("stem_question_mark", sig)
        self.assertNotIn("triple_dot_traversal", sig)

    def test_traversal_still_fires(self):
        self.assertIn("triple_dot_traversal", L.analyse("/a/.../b", "-")[1])
        self.assertIn("triple_dot_traversal", L.analyse("/a", "p=/.../x")[1])
        self.assertIn("triple_dot_traversal", L.analyse("/x/.../iisstart.htm", "-")[1])
        # encoded `...` is not IIS's literal marker
        self.assertIn("triple_dot_traversal", L.analyse("/a", "%2e%2e%2e")[1])

    def test_not_strong(self):
        # truncation + cookieless are two categories but neither is strong
        sev, sig = L.analyse("/(s(abc))/x", "...")
        self.assertEqual(sev, 1)
        self.assertEqual(set(sig), {"cookieless_segment", "field_truncated"})

    def test_legitimate_long_query_is_truncated_not_likely(self):
        hits, _ = scan_text(w3c_line("/search", "..."))
        self.assertEqual(len(hits), 1)
        self.assertEqual((hits[0]["severity"], hits[0]["signals"]), (1, ["field_truncated"]))

    def test_negative_wait_dots(self):
        self.assertEqual(L.analyse("/iisstart.htm", "q=wait..."), (0, []))

    def test_httperr_query_dots_unchanged(self):
        hits, _ = scan_text(httperr_line("/x?..."), HTTPERR_HEADER)
        self.assertEqual(len(hits), 1)
        self.assertIn("triple_dot_traversal", hits[0]["signals"])


class Separators(unittest.TestCase):
    def test_each_raw_and_encoded(self):
        cases = {"line_sep_u2028": (" ", "%E2%80%A8"),
                 "para_sep_u2029": (" ", "%E2%80%A9"),
                 "nel_u0085": ("\u0085", "%C2%85")}
        for name, forms in cases.items():
            for form in forms:
                with self.subTest(name=name, form=form):
                    sev, sig = L.analyse("/a" + form + "b", "-")
                    self.assertEqual((sev, sig), (1, [name]))
                    sev, sig = L.analyse("/a", "x=" + form)
                    self.assertEqual((sev, sig), (1, [name]))

    def test_one_scoring_category(self):
        # three different separators together are still one category: suspect
        sev, sig = L.analyse("/a b c\u0085d", "-")
        self.assertEqual(sev, 1)
        self.assertEqual(set(sig), {"line_sep_u2028", "para_sep_u2029", "nel_u0085"})

    def test_separator_is_strong_with_second_category(self):
        for sep in (" ", " ", "\u0085"):
            with self.subTest(sep=repr(sep)):
                self.assertEqual(L.analyse("/(S(abc))/a" + sep, "-")[0], 2)

    def test_scan_file_keeps_raw_separators_on_one_line(self):
        hits, _ = scan_text(w3c_line("/a b\u0085c d"))
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]["severity"], 1)


class VbBreakout(unittest.TestCase):
    def sig(self, path, query="-", w3c=True):
        return L.analyse(path, query, w3c)

    def test_variants(self):
        good = [
            '/a",1)\n', '/a”,1) b', '/a“,1) ', '/a＂,1)\u0085',
            '/a"　,　1)\r', '/a"，１２）\x00',
            '/a"+,+12US+)+ ', '/a",5i)\n', '/a",5UL)\n', '/a",5%)\n',
            '/a",5&)\n', '/a",5s)\n', '/a" , 5L ) \n',
        ]
        for p in good:
            with self.subTest(p=p):
                self.assertIn("vb_breakout", self.sig(p)[1])

    def test_alone_is_likely(self):
        # only a plain ASCII quote + a plain line feed: nothing else fires
        sev, sig = self.sig('/a",1)\n')
        self.assertEqual((sev, sig), (2, ["vb_breakout"]))

    def test_percent_and_u_encoded(self):
        self.assertIn("vb_breakout", self.sig("/a%22%2C1%29%0A")[1])
        self.assertIn("vb_breakout", self.sig("/a%u201d,1)%u2028")[1])
        self.assertIn("vb_breakout", self.sig("/a%E2%80%9D,1)%E2%80%A8b")[1])

    def test_real_lab_shape(self):
        sig = self.sig("/:”,1) #If+P=0+Then End+Sub", "-")[1]
        self.assertIn("vb_breakout", sig)

    def test_httperr_path_part(self):
        hits, _ = scan_text(httperr_line("/:”,1) #If+P=0?x"), HTTPERR_HEADER)
        self.assertEqual(len(hits), 1)
        self.assertIn("vb_breakout", hits[0]["signals"])
        self.assertEqual(hits[0]["severity"], 2)

    def test_negatives(self):
        for p in ['/a",1)b', '/a",x)\n', '/a,1)\n', '/a",1\n', '/a"1,)\n',
                  '/a",5X)\n', '/a",1(\n']:
            with self.subTest(p=p):
                self.assertNotIn("vb_breakout", self.sig(p)[1])
        # the path only: the same text in the query is not this signal
        self.assertNotIn("vb_breakout", self.sig("/a", '",1)\n')[1])

    def test_curly_quotes_in_search_query(self):
        sev, sig = L.analyse("/search", "q=“hello+world”")
        self.assertEqual(sev, 1)
        self.assertEqual(set(sig), {"curly_quote_left", "curly_quote_right"})
        sev, sig = L.analyse("/search", "q=%E2%80%9Chello%E2%80%9D")
        self.assertEqual(sev, 1)
        self.assertNotIn("vb_breakout", sig)


class PercentU(unittest.TestCase):
    def test_decode_stable(self):
        self.assertEqual(L.decode_stable("%u005c.."), "\\..")
        self.assertEqual(L.decode_stable("%u2028"), " ")
        self.assertEqual(L.decode_stable("%E2%80%A8"), " ")
        self.assertEqual(L.decode_stable("a%20b%u0041"), "a bA")
        self.assertEqual(L.decode_stable("%u00zz"), "%u00zz")

    def test_pass_limit(self):
        self.assertEqual(L.decode_stable("%25u005c"), "\\")          # 2 passes
        self.assertEqual(L.decode_stable("%2525u005c"), "\\")        # 3 passes
        self.assertEqual(L.decode_stable("%252525u005c"), "%u005c")  # 4th pass not done

    def test_lone_surrogate_is_safe(self):
        self.assertEqual(L.decode_stable("%ud83d"), "�")

    def test_backslash_dotdot_in_query(self):
        sev, sig = L.analyse("/a", "%u005c..%u005c..")
        self.assertEqual((sev, sig), (1, ["backslash_dotdot"]))

    def test_u2028_in_query_and_path(self):
        self.assertEqual(L.analyse("/a", "x=%u2028"), (1, ["line_sep_u2028"]))
        self.assertEqual(L.analyse("/a%u2028b", "-"), (1, ["line_sep_u2028"]))

    def test_u_encoded_dots(self):
        self.assertIn("triple_dot_traversal",
                      L.analyse("/x/%u002e%u002e%u002e/iisstart.htm", "-", False)[1])


class NegativesAndExisting(unittest.TestCase):
    def test_clean_rows(self):
        for stem, query in [("/files/report..final.pdf", "-"), ("/iisstart.htm", "-"),
                            ("/a.b/c...d", "-"), ("/x", "q=wait..."), ("/", "-")]:
            with self.subTest(stem=stem):
                self.assertEqual(L.analyse(stem, query), (0, []))

    def test_legitimate_cookieless_url_in_httperr(self):
        # HTTPERR keeps the raw URL, so a normal cookieless session is visible: weak
        sev, sig = L.analyse("/(S(abcdefghij))/default.aspx", "x=1", w3c=False)
        self.assertEqual((sev, sig), (1, ["cookieless_segment"]))

    def test_legitimate_cookieless_url_after_stripping(self):
        # in W3C IIS has already removed the segment: nothing to see
        self.assertEqual(L.analyse("/default.aspx", "x=1"), (0, []))

    def test_long_query_string(self):
        self.assertEqual(L.analyse("/search", "q=" + "a" * 5000), (0, []))

    def test_overlong_path_only_for_stem(self):
        sev, sig = L.analyse("/" + "a" * 300, "-")
        self.assertEqual(sev, 1)
        self.assertTrue(sig[0].startswith("overlong_path("))

    def test_existing_rules(self):
        self.assertEqual(L.analyse("/a", "x=\\..\\..")[0], 1)               # lone \.. suspect
        self.assertEqual(L.analyse("/(X(A))/a", "\\..")[0], 2)              # cookieless + \..
        self.assertEqual(L.analyse("/Windows/WinSxS/x/default.aspx", "-")[0], 2)
        sev, sig = L.analyse("/a”,1)b", "-")
        self.assertEqual((sev, sig), (1, ["curly_quote_right"]))

    def test_cookieless_chain_and_overlong_two_cats(self):
        self.assertEqual(L.analyse("/(S(a))/" + "a" * 300, "-")[0], 1)


class OutputFields(unittest.TestCase):
    def run_main(self, log_text, *extra, header=W3C_HEADER):
        with tempfile.TemporaryDirectory() as d:
            path = os.path.join(d, "u_ex.log")
            with open(path, "w", encoding="utf-8", newline="") as fh:
                fh.write(header + "\n" + log_text + "\n")
            jp, cp = os.path.join(d, "o.json"), os.path.join(d, "o.csv")
            buf = io.StringIO()
            with redirect_stdout(buf):
                rc = L.main([path, "--json", jp, "--csv", cp, *extra])
            with open(jp, encoding="utf-8") as fh:
                data = json.load(fh)
            with open(cp, newline="", encoding="utf-8") as fh:
                rows = list(csv.DictReader(fh))
            return rc, buf.getvalue(), data, rows

    def test_json_csv_and_default_output(self):
        rc, out, data, rows = self.run_main(
            w3c_line("/p/?\\..\\..", "q=1", took="295", sc_bytes="2140"))
        self.assertEqual(rc, 1)
        self.assertEqual(data["matches"][0]["time_taken"], "295")
        self.assertEqual(data["matches"][0]["sc_bytes"], "2140")
        self.assertEqual(rows[0]["time_taken"], "295")
        self.assertEqual(rows[0]["sc_bytes"], "2140")
        # default line unchanged apart from the signal names
        self.assertIn("GET /p/?\\..\\..?q=1 status=404 signals=stem_question_mark,"
                      "backslash_dotdot", out)
        self.assertNotIn("time-taken", out)

    def test_verbose_shows_them(self):
        _, out, _, _ = self.run_main(
            w3c_line("/p/?\\..\\..", "q=1", took="295", sc_bytes="2140"), "-v")
        self.assertIn("sc-bytes=2140", out)
        self.assertIn("time-taken=295", out)

    def test_httperr_rows_have_empty_fields(self):
        _, out, data, rows = self.run_main(
            httperr_line("/x/.../a"), "-v", header=HTTPERR_HEADER)
        self.assertEqual(data["matches"][0]["time_taken"], "")
        self.assertEqual(rows[0]["sc_bytes"], "")
        self.assertIn("time-taken=-", out)

    def test_missing_columns_do_not_crash(self):
        hdr = "#Fields: date time c-ip cs-method cs-uri-stem cs-uri-query sc-status"
        hits, _ = scan_text("2026-12-09 11:43:27 203.0.113.10 GET /a/.../b - 404", hdr)
        self.assertEqual(hits[0]["time_taken"], "")


if __name__ == "__main__":
    unittest.main()
