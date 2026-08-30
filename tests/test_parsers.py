# -*- coding: utf-8 -*-
"""解析函数的单元测试。"""
import unittest

from secbaseline import parsers


class TestParseKeyval(unittest.TestCase):
    def test_basic(self):
        text = "PASS_MAX_DAYS\t90\n# comment\nPASS_MIN_LEN 8\n"
        kv = parsers.parse_keyval(text)
        self.assertEqual(kv["pass_max_days"], "90")
        self.assertEqual(kv["pass_min_len"], "8")

    def test_last_value_wins(self):
        kv = parsers.parse_keyval("A 1\nA 2\n")
        self.assertEqual(kv["a"], "2")

    def test_empty(self):
        self.assertEqual(parsers.parse_keyval(None), {})


class TestParseSshd(unittest.TestCase):
    def test_keys_lowercased_and_comment_stripped(self):
        text = (
            "#PermitRootLogin yes\n"
            "PermitRootLogin no\n"
            "Port 22   # inline comment\n"
            "Match User backup\n"
            "    PermitRootLogin yes\n"
        )
        cfg = parsers.parse_sshd(text)
        self.assertEqual(cfg["permitrootlogin"], "no")
        self.assertEqual(cfg["port"], "22")
        # Match 块内的缩进行不应覆盖全局值
        self.assertNotIn("x11forwarding", cfg)

    def test_inline_comment_removed(self):
        cfg = parsers.parse_sshd("X11Forwarding no # keep safe\n")
        self.assertEqual(cfg["x11forwarding"], "no")


class TestParseShadow(unittest.TestCase):
    def test_empty_password_detected(self):
        text = (
            "root:$6$abc:19900:0:90:7:::\n"
            "daemon:*:19100:0:99999:7:::\n"
            "locked:!:19500:0:99999:7:::\n"
            "danger::19600:0:99999:7:::\n"
        )
        rows = parsers.parse_shadow(text)
        by_name = {r["name"]: r["passwd"] for r in rows}
        self.assertEqual(by_name["danger"], "")
        self.assertEqual(by_name["locked"], "!")

    def test_empty_input(self):
        self.assertEqual(parsers.parse_shadow(None), [])


class TestParsePasswd(unittest.TestCase):
    def test_fields(self):
        rows = parsers.parse_passwd(
            "root:x:0:0:root:/root:/bin/bash\ntoor:x:0:0:b:/root:/bin/bash\n"
        )
        self.assertEqual(len(rows), 2)
        self.assertEqual(rows[0]["uid"], "0")
        self.assertEqual(rows[1]["name"], "toor")


class TestUmask(unittest.TestCase):
    def test_last_umask(self):
        text = "# umask 022\numask 027\nexport EDITOR=vim\n"
        self.assertEqual(parsers.umask_value(text), "027")

    def test_missing(self):
        self.assertIsNone(parsers.umask_value("export PATH=$PATH\n"))


if __name__ == "__main__":
    unittest.main()
