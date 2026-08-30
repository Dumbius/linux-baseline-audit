# -*- coding: utf-8 -*-
"""端到端测试：demo 模式下执行全部检查，验证关键检查项的判定与评分。"""
import unittest

from secbaseline.checks import run_all
from secbaseline.host import HostView
from secbaseline.models import compute_score, PASS, FAIL, WARN, UNKNOWN, HIGH
from secbaseline.report import render_html, render_json, status_counts


def results_by_id():
    host = HostView(demo=True)
    return {r.check_id: r for r in run_all(host)}


class TestDemoRun(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.results = results_by_id()

    def test_total_checks(self):
        self.assertEqual(len(self.results), 46)

    def test_uid0_backdoor_detected(self):
        r = self.results["SEC-ACC-02"]
        self.assertEqual(r.status, FAIL)
        self.assertIn("toor", r.detail)

    def test_root_login_allowed_detected(self):
        r = self.results["SEC-SSH-01"]
        self.assertEqual(r.status, FAIL)
        self.assertIn("yes", r.detail)

    def test_min_len_too_short(self):
        self.assertEqual(self.results["SEC-ACC-04"].status, FAIL)

    def test_no_faillock(self):
        self.assertEqual(self.results["SEC-ACC-06"].status, FAIL)

    def test_shadow_perm_ok(self):
        self.assertEqual(self.results["SEC-FILE-02"].status, PASS)

    def test_firewall_active(self):
        self.assertEqual(self.results["SEC-NET-08"].status, PASS)

    def test_log_martians_off(self):
        self.assertEqual(self.results["SEC-NET-07"].status, FAIL)

    def test_listen_8080_warn(self):
        r = self.results["SEC-SVC-03"]
        self.assertEqual(r.status, WARN)
        self.assertIn("8080", r.detail)

    def test_auditd_warn(self):
        self.assertEqual(self.results["SEC-LOG-02"].status, WARN)

    def test_no_empty_password(self):
        self.assertEqual(self.results["SEC-ACC-01"].status, PASS)

    def test_every_check_has_known_status_and_severity(self):
        valid = {PASS, FAIL, WARN, UNKNOWN}
        severities = {HIGH, "medium", "low"}
        for r in self.results.values():
            self.assertIn(r.status, valid, r.check_id)
            self.assertIn(r.severity, severities, r.check_id)


class TestScoringAndReport(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        host = HostView(demo=True)
        cls.results = run_all(host)
        cls.score, cls.grade = compute_score(cls.results)

    def test_score_in_range(self):
        self.assertTrue(0 <= self.score <= 100)
        self.assertIn(self.grade, "ABCD")

    def test_status_counts_add_up(self):
        counts = status_counts(self.results)
        self.assertEqual(sum(counts.values()), 46)

    def test_html_report_renders(self):
        html = render_html(self.results, {"主机": "demo"}, self.score, self.grade)
        self.assertIn("Linux 安全基线巡检报告", html)
        self.assertIn("SEC-ACC-02", html)
        self.assertIn("等级", html)

    def test_json_report_renders(self):
        import json
        data = json.loads(render_json(self.results, {"主机": "demo"}, self.score, self.grade))
        self.assertEqual(data["grade"], self.grade)
        self.assertEqual(len(data["checks"]), 46)


if __name__ == "__main__":
    unittest.main()
