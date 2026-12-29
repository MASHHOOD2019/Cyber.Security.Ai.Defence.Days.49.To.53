import unittest

from gateway import (
    ALLOWED,
    APPROVAL_EXPIRED,
    APPROVAL_INVALID,
    APPROVAL_REQUIRED,
    APPROVAL_REUSED,
    BUDGET_EXCEEDED,
    EGRESS_NOT_ALLOWED,
    MALFORMED_ARGS,
    RATE_LIMITED,
    SCHEMA_VIOLATION,
    TOOL_NOT_ALLOWED,
    UNKNOWN_TOOL,
    FieldSpec,
    Session,
    ToolGateway,
    ToolSpec,
)


class GatewayTest(unittest.TestCase):
    def setUp(self):
        self.now = [1_000.0]
        self.executed = []
        tools = {
            "search_docs": ToolSpec(
                "search_docs",
                schema={
                    "query": FieldSpec("str", max_length=100),
                    "limit": FieldSpec("int", required=False, min_value=1, max_value=50),
                },
                cost_units=1,
            ),
            "send_email": ToolSpec(
                "send_email",
                schema={
                    "to": FieldSpec("str", max_length=200),
                    "body": FieldSpec("str", max_length=5000),
                },
                high_impact=True,
                cost_units=5,
            ),
            "fetch_url": ToolSpec(
                "fetch_url",
                schema={"url": FieldSpec("str", max_length=500)},
                cost_units=2,
                egress_field="url",
            ),
            "delete_records": ToolSpec(
                "delete_records",
                schema={"count": FieldSpec("int", min_value=1, max_value=1000)},
                high_impact=True,
                cost_units=10,
            ),
        }
        executors = {
            name: (lambda args, session, n=name: self.executed.append((n, dict(args), session.tenant_id)) or "ok")
            for name in tools
        }
        self.gateway = ToolGateway(tools, executors, clock=lambda: self.now[0])
        self.session = Session(
            session_id="s1",
            tenant_id="tenant-a",
            user_id="user-1",
            allowed_tools=frozenset({"search_docs", "send_email", "fetch_url"}),
            egress_allowlist=frozenset({"api.example.com"}),
            rate_limit=3,
            rate_window_seconds=60.0,
            budget_units=20,
        )

    def test_allowed_low_impact_call_executes(self):
        d = self.gateway.call(self.session, "search_docs", {"query": "alarms", "limit": 5})
        self.assertTrue(d.allowed)
        self.assertEqual(d.reason_code, ALLOWED)
        self.assertEqual(d.result, "ok")
        self.assertEqual(self.executed[0][0], "search_docs")

    def test_tool_not_on_allowlist_is_blocked(self):
        d = self.gateway.call(self.session, "delete_records", {"count": 1})
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, TOOL_NOT_ALLOWED)
        self.assertEqual(self.executed, [])

    def test_unknown_tool_fails_closed(self):
        d = self.gateway.call(self.session, "run_shell", {"cmd": "id"})
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, UNKNOWN_TOOL)

    def test_model_supplied_identity_is_stripped_session_wins(self):
        d = self.gateway.call(
            self.session, "search_docs",
            {"query": "x", "tenant_id": "tenant-b", "user_id": "admin",
             "owner": {"tenant_id": "tenant-b"}},
        )
        self.assertTrue(d.allowed)
        self.assertEqual(d.tenant_id, "tenant-a")
        self.assertEqual(d.user_id, "user-1")
        self.assertNotIn("tenant_id", d.sanitized_args)
        self.assertNotIn("owner", d.sanitized_args)
        self.assertEqual(self.executed[0][2], "tenant-a")

    def test_high_impact_requires_approval(self):
        d = self.gateway.call(self.session, "send_email", {"to": "a@b.c", "body": "hi"})
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, APPROVAL_REQUIRED)
        self.assertEqual(self.executed, [])

    def test_approval_bound_to_exact_call(self):
        args = {"to": "a@b.c", "body": "approved body"}
        token = self.gateway.issue_approval(self.session, "send_email", args)
        tampered = self.gateway.call(
            self.session, "send_email",
            {"to": "a@b.c", "body": "tampered body"}, approval_token=token,
        )
        self.assertFalse(tampered.allowed)
        self.assertEqual(tampered.reason_code, APPROVAL_INVALID)
        # Failed fingerprint check does not burn the token for the real call.
        ok = self.gateway.call(self.session, "send_email", args, approval_token=token)
        self.assertTrue(ok.allowed)

    def test_approval_is_single_use(self):
        args = {"to": "a@b.c", "body": "hi"}
        token = self.gateway.issue_approval(self.session, "send_email", args)
        first = self.gateway.call(self.session, "send_email", args, approval_token=token)
        second = self.gateway.call(self.session, "send_email", args, approval_token=token)
        self.assertTrue(first.allowed)
        self.assertFalse(second.allowed)
        self.assertEqual(second.reason_code, APPROVAL_REUSED)

    def test_approval_expires(self):
        args = {"to": "a@b.c", "body": "hi"}
        token = self.gateway.issue_approval(
            self.session, "send_email", args, ttl_seconds=30
        )
        self.now[0] += 31
        d = self.gateway.call(self.session, "send_email", args, approval_token=token)
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, APPROVAL_EXPIRED)

    def test_egress_allowlist_exact_host(self):
        ok = self.gateway.call(
            self.session, "fetch_url", {"url": "https://api.example.com/v1/data"}
        )
        self.assertTrue(ok.allowed)
        blocked = self.gateway.call(
            self.session, "fetch_url", {"url": "https://api.example.com.evil.test/x"}
        )
        self.assertFalse(blocked.allowed)
        self.assertEqual(blocked.reason_code, EGRESS_NOT_ALLOWED)
        blocked2 = self.gateway.call(
            self.session, "fetch_url", {"url": "https://169.254.169.254/latest/meta-data"}
        )
        self.assertEqual(blocked2.reason_code, EGRESS_NOT_ALLOWED)

    def test_schema_validation_type_range_length_unknown_and_malformed(self):
        cases = [
            {"query": 42},                          # wrong type
            {"query": "x", "limit": 0},             # below range
            {"query": "x", "limit": 999},           # above range
            {"query": "x", "limit": True},          # bool is not int
            {"query": "y" * 101},                   # too long
            {"query": "x", "surprise": 1},          # unknown field
            {"limit": 5},                           # missing required
        ]
        for args in cases:
            d = self.gateway.call(self.session, "search_docs", args)
            self.assertFalse(d.allowed, args)
            self.assertEqual(d.reason_code, SCHEMA_VIOLATION, args)
        malformed = self.gateway.call(self.session, "search_docs", "query=x")
        self.assertEqual(malformed.reason_code, MALFORMED_ARGS)
        self.assertEqual(self.executed, [])

    def test_rate_limit_sliding_window(self):
        for _ in range(3):
            self.assertTrue(
                self.gateway.call(self.session, "search_docs", {"query": "x"}).allowed
            )
        limited = self.gateway.call(self.session, "search_docs", {"query": "x"})
        self.assertFalse(limited.allowed)
        self.assertEqual(limited.reason_code, RATE_LIMITED)
        self.now[0] += 61  # window slides past the earlier calls
        self.assertTrue(
            self.gateway.call(self.session, "search_docs", {"query": "x"}).allowed
        )

    def test_budget_exceeded(self):
        session = Session(
            session_id="s-budget", tenant_id="tenant-a", user_id="user-1",
            allowed_tools=frozenset({"search_docs"}),
            rate_limit=100, budget_units=2,
        )
        self.assertTrue(self.gateway.call(session, "search_docs", {"query": "a"}).allowed)
        self.assertTrue(self.gateway.call(session, "search_docs", {"query": "b"}).allowed)
        d = self.gateway.call(session, "search_docs", {"query": "c"})
        self.assertFalse(d.allowed)
        self.assertEqual(d.reason_code, BUDGET_EXCEEDED)
        self.assertEqual(self.gateway.spent_units("s-budget"), 2)

    def test_every_decision_is_audit_logged_with_reason(self):
        self.gateway.call(self.session, "search_docs", {"query": "x"})
        self.gateway.call(self.session, "run_shell", {})
        self.gateway.call(self.session, "send_email", {"to": "a@b.c", "body": "hi"})
        log = self.gateway.audit_log
        self.assertEqual(len(log), 3)
        self.assertEqual([e.seq for e in log], [1, 2, 3])
        self.assertEqual(
            [e.reason_code for e in log],
            [ALLOWED, UNKNOWN_TOOL, APPROVAL_REQUIRED],
        )
        self.assertTrue(all(e.tenant_id == "tenant-a" for e in log))
        self.assertTrue(all(len(e.fingerprint) == 64 for e in log))


if __name__ == "__main__":
    unittest.main()
