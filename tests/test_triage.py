"""Tests for nemesiis_triage.py (stubbed responses only, no network).
Run: python3 -m unittest discover -s tests"""
import csv
import io
import json
import os
import re
import sys
import tempfile
import unittest
from contextlib import redirect_stdout
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import nemesiis_triage as T  # noqa: E402

IIS = {"server": "Microsoft-IIS/10.0", "x-powered-by": "ASP.NET"}


def resp(status=200, headers=None, body=b"x"):
    return {"status": status, "headers": {k.lower(): v for k, v in (headers or {}).items()},
            "body_len": len(body), "body_hash": __import__("hashlib").sha256(body).hexdigest()[:16]}


class Stub:
    """Replacement for T.request: answers by path pattern, records the paths."""

    def __init__(self, handler):
        self.handler = handler
        self.paths = []

    def __call__(self, scheme, host, port, path, timeout, verify_tls):
        self.paths.append(path)
        out = self.handler(path)
        if isinstance(out, Exception):
            raise out
        return out


def patched(handler):
    stub = Stub(handler)
    return stub, mock.patch.object(T, "request", stub)


class Classify(unittest.TestCase):
    def test_httpapi_is_unconfirmed_not_non_iis(self):
        v, d = T.classify({"headers": {"server": "Microsoft-HTTPAPI/2.0"},
                           "server": "Microsoft-HTTPAPI/2.0"})
        self.assertEqual(v, T.V_UNCONFIRMED)
        self.assertIn("HTTP.sys", d)
        self.assertIn("Windows", d)
        self.assertIn("another host name", d)
        self.assertIn("rescan", d)
        self.assertIn("host name", d)

    def test_httpapi_lowercase_banner(self):
        v, _ = T.classify({"headers": {}, "server": "microsoft-httpapi/2.0"})
        self.assertEqual(v, T.V_UNCONFIRMED)

    def test_other_branches_unchanged(self):
        self.assertEqual(T.classify({"headers": {}, "server": "nginx/1.25"})[0], T.V_NON_IIS)
        v, d = T.classify({"headers": {}, "server": None})
        self.assertEqual(v, T.V_UNCONFIRMED)
        self.assertIn("no identifying headers", d)
        self.assertEqual(T.classify({"headers": {}, "server": "Microsoft-IIS/10.0"})[0],
                         T.V_IN_SCOPE)

    def test_aspx_headers_identify_framework(self):
        info = {"headers": {"server": "Microsoft-IIS/10.0"}, "server": "Microsoft-IIS/10.0",
                "aspx_headers": {"x-aspnet-version": "4.0.30319"}}
        v, d = T.classify(info)
        self.assertEqual(v, T.V_IN_SCOPE)
        self.assertIn(".aspx probe", d)
        self.assertIn("x-aspnet-version", d)
        self.assertIn("IIS + ASP.NET Framework identified", d)

    def test_aspx_mvc_header(self):
        v, d = T.classify({"headers": {"server": "Microsoft-IIS/10.0"},
                           "server": "Microsoft-IIS/10.0",
                           "aspx_headers": {"x-aspnetmvc-version": "5.2"}})
        self.assertEqual(v, T.V_IN_SCOPE)
        self.assertIn("x-aspnetmvc-version on the .aspx probe", d)

    def test_root_header_text_unchanged(self):
        v, d = T.classify({"headers": {"server": "Microsoft-IIS/10.0",
                                       "x-aspnet-version": "4.0.30319"},
                           "server": "Microsoft-IIS/10.0"})
        self.assertEqual(v, T.V_IN_SCOPE)
        self.assertIn("(x-aspnet-version)", d)
        self.assertNotIn(".aspx", d)

    def test_aspx_header_behind_proxy(self):
        v, d = T.classify({"headers": {"server": "nginx"}, "server": "nginx",
                           "aspx_headers": {"x-aspnet-version": "4.0.30319"}})
        self.assertEqual(v, T.V_IN_SCOPE)
        self.assertIn(".aspx probe", d)


class AspxProbe(unittest.TestCase):
    def test_probe_path_shape_and_headers(self):
        stub, p = patched(lambda path: resp(404, {"X-AspNet-Version": "4.0.30319",
                                                  "X-AspNetMvc-Version": "5.2"}))
        with p:
            st, found = T.probe_aspx("http", "h", 80, 5, False)
        self.assertEqual(st, 404)
        self.assertEqual(found, {"x-aspnet-version": "4.0.30319",
                                 "x-aspnetmvc-version": "5.2"})
        self.assertRegex(stub.paths[0], r"^/[0-9a-f]{16}\.aspx$")

    def test_no_headers(self):
        _, p = patched(lambda path: resp(404, {"X-Powered-By": "ASP.NET"}))
        with p:
            self.assertEqual(T.probe_aspx("http", "h", 80, 5, False), (404, {}))

    def test_failed_request(self):
        _, p = patched(lambda path: OSError("boom"))
        with p:
            self.assertEqual(T.probe_aspx("http", "h", 80, 5, False), (None, {}))

    def test_scan_one_identifies_framework_from_aspx(self):
        def handler(path):
            if path == "/":
                return resp(200, IIS, b"iis start")
            if path.endswith(".aspx"):
                return resp(404, dict(IIS, **{"X-AspNet-Version": "4.0.30319"}))
            if path.startswith("/(S("):
                return resp(404)
            return resp(404)
        stub, p = patched(handler)
        with p:
            r = T.scan_one("http://h", 5, False, passive=False)
        self.assertEqual(r["verdict"], T.V_IN_SCOPE)
        self.assertIn(".aspx probe", r["detail"])
        self.assertEqual(r["aspx_probe_status"], 404)
        self.assertEqual(r["aspnet_version"], "4.0.30319")
        self.assertEqual(len(stub.paths), 4)

    def test_scan_one_failed_aspx_does_not_change_verdict(self):
        def handler(path):
            if path.endswith(".aspx"):
                return OSError("reset")
            return resp(200 if path == "/" else 404, IIS)
        _, p = patched(handler)
        with p:
            r = T.scan_one("http://h", 5, False, passive=False)
        self.assertEqual(r["verdict"], T.V_IN_SCOPE)
        self.assertIn("to be confirmed on host", r["detail"])
        self.assertIsNone(r["aspx_probe_status"])
        self.assertIsNone(r["aspnet_version"])

    def test_passive_sends_only_root(self):
        stub, p = patched(lambda path: resp(200, IIS))
        with p:
            r = T.scan_one("http://h", 5, False, passive=True)
        self.assertEqual(stub.paths, ["/"])
        self.assertIsNone(r["aspx_probe_status"])

    def test_root_header_still_wins_without_probe_text(self):
        def handler(path):
            return resp(200 if path == "/" else 404, dict(IIS, **{"X-AspNet-Version": "4.0.30319"}))
        _, p = patched(handler)
        with p:
            r = T.scan_one("http://h", 5, False, passive=False)
        self.assertNotIn(".aspx probe", r["detail"])

    def test_scan_one_httpapi_by_ip(self):
        _, p = patched(lambda path: resp(404, {"Server": "Microsoft-HTTPAPI/2.0"}))
        with p:
            r = T.scan_one("http://192.0.2.7", 5, False, passive=False)
        self.assertEqual(r["verdict"], T.V_UNCONFIRMED)
        self.assertIn("HTTP.sys", r["detail"])


class CookielessRedirect(unittest.TestCase):
    ROOT = resp(302, {"Location": "/Default.aspx"}, b"moved")

    def run_probe(self, probe_resp, control_resp, root=None):
        def handler(path):
            return probe_resp if path.startswith("/(S(") else control_resp
        _, p = patched(handler)
        with p:
            return T.probe_cookieless("http", "h", 80, 5, False, root or self.ROOT)

    def test_same_redirect_and_control_differs_is_yes(self):
        st = self.run_probe(resp(302, {"Location": "/Default.aspx"}), resp(404))
        self.assertEqual(st[0], "yes")
        self.assertEqual(st[1:3], (302, 404))

    def test_segment_in_location_is_ignored(self):
        # Location is built from the tokenised path; token is carried and the
        # control does not echo: also "yes" (existing rule)
        def handler(path):
            if path.startswith("/(S("):
                tok = re.search(r"\(S\(([0-9a-f]+)\)\)", path).group(1)
                return resp(302, {"Location": f"/(S({tok}))/Default.aspx"})
            return resp(404)
        _, p = patched(handler)
        with p:
            self.assertEqual(T.probe_cookieless("http", "h", 80, 5, False, self.ROOT)[0], "yes")

    def test_control_with_other_redirect_is_yes(self):
        st = self.run_probe(resp(302, {"Location": "/Default.aspx"}),
                            resp(302, {"Location": "/missing.aspx"}))
        self.assertEqual(st[0], "yes")

    def test_catch_all_redirect_is_unknown(self):
        st = self.run_probe(resp(302, {"Location": "/Default.aspx"}),
                            resp(302, {"Location": "/Default.aspx"}))
        self.assertEqual(st[0], "unknown")
        self.assertIn("catch-all", st[3])

    def test_control_echoing_its_path_is_unknown(self):
        def handler(path):
            if path.startswith("/(S("):
                return resp(302, {"Location": "/Default.aspx"})
            return resp(302, {"Location": f"/login?ReturnUrl={path}"})
        _, p = patched(handler)
        with p:
            self.assertEqual(T.probe_cookieless("http", "h", 80, 5, False, self.ROOT)[0],
                             "unknown")

    def test_different_status_or_location_is_unknown(self):
        self.assertEqual(self.run_probe(resp(301, {"Location": "/Default.aspx"}),
                                        resp(404))[0], "unknown")
        self.assertEqual(self.run_probe(resp(302, {"Location": "/other"}), resp(404))[0],
                         "unknown")
        # existing rule kept: a plain 404 for the probe is "no" even if `/` redirects
        self.assertEqual(self.run_probe(resp(404), resp(404))[0], "no")

    def test_root_without_location_is_unknown(self):
        st = self.run_probe(resp(302, {}), resp(404), root=resp(302, {}, b"m"))
        self.assertEqual(st[0], "unknown")

    def test_https_redirect_is_not_a_yes(self):
        # http->https redirect of everything: the probe's Location carries the
        # segment, the control's echoes its path: inconclusive
        root = resp(301, {"Location": "https://h/"})
        def handler(path):
            return resp(301, {"Location": "https://h" + path})
        _, p = patched(handler)
        with p:
            self.assertEqual(T.probe_cookieless("http", "h", 80, 5, False, root)[0], "unknown")

    def test_non_redirect_rules_unchanged(self):
        root = resp(200, body=b"home")
        self.assertEqual(self.run_probe(resp(404), resp(404), root=root)[0], "no")
        self.assertEqual(self.run_probe(resp(200, body=b"home"), resp(404), root=root)[0], "yes")
        self.assertEqual(self.run_probe(resp(200, body=b"home"), resp(200, body=b"home"),
                                        root=root)[0], "unknown")

    def test_scan_one_redirecting_root(self):
        def handler(path):
            if path == "/":
                return resp(302, dict(IIS, Location="/Default.aspx"), b"m")
            if path.startswith("/(S("):
                return resp(302, dict(IIS, Location="/Default.aspx"), b"m")
            return resp(404, IIS)
        _, p = patched(handler)
        with p:
            r = T.scan_one("http://h", 5, False, passive=False)
        self.assertEqual(r["cookieless_rewrite"], "yes")


class MainOutput(unittest.TestCase):
    def test_banner_json_csv(self):
        def handler(path):
            if path == "/":
                return resp(200, IIS)
            if path.endswith(".aspx"):
                return resp(404, dict(IIS, **{"X-AspNet-Version": "4.0.30319"}))
            return resp(404, IIS)
        _, p = patched(handler)
        with tempfile.TemporaryDirectory() as d:
            jp, cp = os.path.join(d, "o.json"), os.path.join(d, "o.csv")
            buf = io.StringIO()
            with p, redirect_stdout(buf):
                rc = T.main(["http://h", "--json", jp, "--csv", cp])
            with open(jp) as fh:
                data = json.load(fh)
            with open(cp, newline="") as fh:
                rows = list(csv.DictReader(fh))
        out = buf.getvalue()
        self.assertEqual(rc, 1)
        self.assertIn("GET /<hex>.aspx", out)
        self.assertEqual(data[0]["aspx_probe_status"], 404)
        self.assertEqual(rows[0]["aspx_probe_status"], "404")

    def test_passive_banner_unchanged(self):
        _, p = patched(lambda path: resp(200, IIS))
        buf = io.StringIO()
        with p, redirect_stdout(buf):
            T.main(["http://h", "--passive"])
        self.assertIn("Benign requests only (--passive): GET / . No exploitation.", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
