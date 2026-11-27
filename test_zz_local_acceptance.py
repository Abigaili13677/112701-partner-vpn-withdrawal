"""委托撤回、存量会话核查、可见性与办理服务的行为测试。

全部基于仓库内合成记录或测试内构造的内存资料，无网络、无第三方依赖。
"""
import copy
import io
import json
from contextlib import redirect_stdout
from pathlib import Path
import tempfile
import unittest

import service
from service import (
    Actor,
    NotAuthorized,
    ScopeViolation,
    Service,
    account_can_reach,
    analyze,
    authority_status,
    can_reach,
    device_can_reach,
    filter_sources,
    identity_index,
    load_sources,
    resolve_sessions,
    trace_receipt,
)

RECORDS = Path(__file__).with_name("records")


def seed():
    return load_sources(RECORDS)


def add(src, key, *rows):
    for row in rows:
        src.setdefault(key, []).append(row)
    return src


class SeedScenarioTests(unittest.TestCase):
    def setUp(self):
        self.report = analyze(seed())

    def test_report_is_json_serializable(self):
        json.dumps(self.report, ensure_ascii=False)

    def test_time_horizon_uses_latest_fact_not_expiry(self):
        # 最新事实是 58（迟到回报 received），不能把 expires=100 当成当前时间。
        self.assertEqual(self.report["as_of"], 58)

    def test_authority_prescribed_status(self):
        auth = self.report["authority"]
        self.assertEqual(auth["contract-A"]["status"], "revoked")
        self.assertFalse(auth["contract-A"]["permitted"])
        self.assertEqual(auth["contract-B"]["status"], "active")
        self.assertTrue(auth["contract-B"]["permitted"])

    def test_same_device_parallel_mandates_do_not_merge_scope(self):
        auth = self.report["authority"]
        self.assertEqual(auth["contract-A"]["parallel_mandates"], ["contract-B"])
        self.assertEqual(auth["contract-B"]["parallel_mandates"], ["contract-A"])
        # v-lap 在 county-b 仍有有效委托，但不能据此进入 county-a。
        self.assertIsNone(device_can_reach(seed(), "v-lap", "county-a", now=58))
        self.assertEqual(device_can_reach(seed(), "v-lap", "county-b", now=58), "contract-B")
        self.assertFalse(can_reach(seed(), "contract-B", "county-a", now=58))
        self.assertTrue(can_reach(seed(), "contract-B", "county-b", now=58))
        self.assertFalse(can_reach(seed(), "contract-A", "county-a", now=58))
        # 撤权生效前，contract-A 在其时限与范围内可用。
        self.assertTrue(can_reach(seed(), "contract-A", "county-a", now=45))

    def test_alias_peer_is_correlated_with_basis(self):
        sessions = self.report["sessions"]
        self.assertEqual(set(sessions), {"alpha-q", "beta-q"})
        alpha = sessions["alpha-q"]
        self.assertEqual(set(alpha["members"]), {"alpha-q", "peer-11"})
        self.assertEqual(alpha["correlation_basis"], ["sess-A-peer"])
        self.assertEqual(alpha["sites"], ["outer"])
        self.assertEqual(alpha["contract"], "contract-A")
        self.assertEqual(identity_index(seed())["peer-11"], "alpha-q")
        # 观察记录 id 也能解析到真实会话。
        self.assertEqual(identity_index(seed())["sess-A-peer"], "alpha-q")

    def test_stop_1_confirmed_closed_by_late_receipt(self):
        order = self.report["orders"]["stop-1"]
        self.assertEqual(order["verified_state"], "closed")
        self.assertTrue(order["closed"])
        self.assertEqual(order["confirmed_sessions"], ["alpha-q"])
        receipt = order["receipts"][0]
        self.assertTrue(receipt["verified"])
        self.assertTrue(receipt["late"])  # at=52, received=58
        gateway_check = next(c for c in receipt["checks"] if c["check"] == "gateway_confirmation")
        self.assertEqual(gateway_check["code"], "confirmed_on_site")

    def test_revocation_is_not_treated_as_disconnection_by_itself(self):
        # 规定状态已撤权，但真正给出“已收口”结论的是回执+网关位置佐证。
        alpha = self.report["sessions"]["alpha-q"]
        self.assertTrue(alpha["confirmed_closed"])
        self.assertEqual(alpha["closure"]["confirmed_by_receipt"], "end-right")
        self.assertEqual(alpha["closure"]["order"], "stop-1")

    def test_recorded_state_lag_is_a_discrepancy(self):
        order = self.report["orders"]["stop-1"]
        self.assertEqual(order["recorded_state"], "requested")
        self.assertTrue(order["state_discrepancy"])
        self.assertIn("stop-1", self.report["disposition_diff"])

    def test_unaffected_county_b_task_is_preserved(self):
        beta = self.report["sessions"]["beta-q"]
        self.assertFalse(beta["closed"])
        self.assertTrue(beta["active"])
        draft = self.report["plans"]["draft-b"]
        self.assertFalse(draft["approved"])
        self.assertTrue(draft["protected"])
        self.assertFalse(draft["approvable"])

    def test_clean_seed_has_no_open_investigation(self):
        self.assertEqual(self.report["investigations"], [])

    def test_duty_board_has_three_views(self):
        duty = self.report["duty"]
        self.assertIn("prescribed_status", duty)
        self.assertIn("observed_status", duty)
        self.assertIn("disposition_diff_after_approval", duty)


class TraceTests(unittest.TestCase):
    def test_late_receipt_finds_historical_contract_session_order(self):
        trace = trace_receipt(seed(), "end-right")
        self.assertTrue(trace["retrievable"])
        self.assertEqual(trace["contract"]["id"], "contract-A")
        self.assertEqual(trace["order"]["id"], "stop-1")
        self.assertEqual(trace["canonical_session"], "alpha-q")
        self.assertIn("sess-A-peer", trace["correlation_basis"])
        self.assertTrue(trace["times"]["late"])
        self.assertEqual(trace["times"]["received_at"], 58)


class VerificationEdgeCaseTests(unittest.TestCase):
    def test_unknown_seen_id_keeps_order_pending_and_opens_investigation(self):
        src = add(copy.deepcopy(seed()), "dispositions",
                  {"id": "stop-x", "contract": "contract-A", "sessions": ["alpha-q"],
                   "state": "requested", "at": 60},
                  {"id": "end-x", "for": "stop-x", "seen_id": "ghost-9",
                   "at": 61, "received": 62, "confirmed_on": "outer"})
        rep = analyze(src)
        order = rep["orders"]["stop-x"]
        self.assertEqual(order["verified_state"], "pending")
        codes = order["receipts"][0]["failure_codes"]
        self.assertIn("seen_id_not_observed", codes)
        self.assertTrue(any(i.get("order") == "stop-x" for i in rep["investigations"]))

    def test_confirmation_site_mismatch_is_not_closure(self):
        src = add(copy.deepcopy(seed()), "dispositions",
                  {"id": "stop-3", "contract": "contract-A", "sessions": ["alpha-q"],
                   "state": "approved", "approved": True, "at": 60},
                  {"id": "end-3", "for": "stop-3", "seen_id": "peer-11",
                   "at": 61, "received": 70, "confirmed_on": "inner"})
        rep = analyze(src)
        order = rep["orders"]["stop-3"]
        self.assertEqual(order["verified_state"], "pending")
        self.assertIn("confirmation_site_unmatched", order["receipts"][0]["failure_codes"])

    def test_plausible_alias_without_relation_goes_to_investigation(self):
        src = copy.deepcopy(seed())
        add(src, "observations",
            {"id": "sess-A2", "observed_id": "alpha-q-2", "contract": "contract-A",
             "site": "outer", "started": 59})
        add(src, "dispositions",
            {"id": "stop-9", "contract": "contract-A", "sessions": ["alpha-q"],
             "state": "requested", "at": 60},
            {"id": "end-9", "for": "stop-9", "seen_id": "alpha-q-2",
             "at": 61, "confirmed_on": "outer"})
        rep = analyze(src)
        self.assertEqual(rep["orders"]["stop-9"]["verified_state"], "pending")
        codes = rep["orders"]["stop-9"]["receipts"][0]["failure_codes"]
        self.assertIn("alias_without_basis", codes)
        self.assertTrue(any("alias_without_basis" in i.get("codes", [])
                            for i in rep["investigations"]))

    def test_old_plan_evidence_and_recurring_observation_do_not_close_new_order(self):
        src = copy.deepcopy(seed())
        add(src, "dispositions",
            {"id": "stop-2", "contract": "contract-A", "sessions": ["alpha-q"],
             "state": "requested", "at": 63})
        add(src, "observations",
            {"id": "sess-A-repeat", "observed_id": "peer-11", "contract": "contract-A",
             "relation": "alpha-q", "status": "seen", "at": 64})
        rep = analyze(src)
        new_order = rep["orders"]["stop-2"]
        self.assertEqual(new_order["verified_state"], "pending")
        self.assertTrue(new_order["pending"])
        # 旧回执只属于 stop-1，不能挂到 stop-2。
        self.assertEqual(new_order["receipts"], [])
        self.assertEqual(rep["orders"]["stop-1"]["verified_state"], "closed")
        self.assertTrue(any(i.get("order") == "stop-2" for i in rep["investigations"]))

    def test_new_receipt_explicitly_for_new_order_closes_it(self):
        src = copy.deepcopy(seed())
        add(src, "dispositions",
            {"id": "stop-2", "contract": "contract-A", "sessions": ["alpha-q"],
             "state": "requested", "at": 63},
            {"id": "end-2", "for": "stop-2", "seen_id": "peer-11",
             "at": 65, "received": 66, "confirmed_on": "outer"})
        rep = analyze(src)
        self.assertEqual(rep["orders"]["stop-2"]["verified_state"], "closed")

    def test_partial_closure_reports_missing_session(self):
        src = copy.deepcopy(seed())
        add(src, "dispositions",
            {"id": "stop-multi", "contract": "contract-A",
             "sessions": ["alpha-q", "beta-q"], "state": "approved", "approved": True, "at": 60},
            {"id": "end-multi", "for": "stop-multi", "seen_id": "peer-11",
             "at": 61, "confirmed_on": "outer"})
        rep = analyze(src)
        order = rep["orders"]["stop-multi"]
        self.assertEqual(order["verified_state"], "partially_closed")
        self.assertEqual(order["confirmed_sessions"], ["alpha-q"])
        self.assertEqual(order["missing_sessions"], ["beta-q"])
        self.assertFalse(order["diff"]["complete"])


class AuthorityTimeTests(unittest.TestCase):
    def test_expiry(self):
        src = seed()
        self.assertEqual(authority_status(src, now=99)["contract-B"]["status"], "active")
        self.assertEqual(authority_status(src, now=100)["contract-B"]["status"], "expired")
        # contract-A 虽在 90 到期，但 50 已撤权，状态优先为 revoked。
        self.assertEqual(authority_status(src, now=200)["contract-A"]["status"], "revoked")


class AccountAndHandoverTests(unittest.TestCase):
    def test_contractor_account_cannot_borrow_other_mandate_scope(self):
        src = copy.deepcopy(seed())
        for row in src["authority"]:
            if row["id"] in ("contract-A", "contract-B"):
                row["account"] = "vendor-account"
        self.assertIsNone(account_can_reach(src, "vendor-account", "county-a", now=58))
        self.assertEqual(
            account_can_reach(src, "vendor-account", "county-b", now=58), "contract-B"
        )
        auth = authority_status(src, now=58)
        self.assertEqual(auth["contract-A"]["parallel_mandates"], ["contract-B"])

    def test_handover_ends_old_mandate_and_registers_successor(self):
        svc = Service.load(RECORDS)
        result = svc.handover_commission("contract-B", effective=110, expires=200)
        new_id = result["new"]["id"]
        rep = svc.analyze(now=120)
        self.assertEqual(rep["authority"]["contract-B"]["status"], "handed_over")
        self.assertEqual(rep["authority"]["contract-B"]["handed_over_to"], new_id)
        self.assertTrue(rep["authority"][new_id]["permitted"])
        # 既有 beta-q 仍挂在历史委托 contract-B 下，不被并入新委托范围。
        self.assertEqual(rep["sessions"]["beta-q"]["contract"], "contract-B")
        self.assertTrue(any(e["action"] == "handover_commission" for e in svc.audit))


class VisibilityTests(unittest.TestCase):
    def test_county_a_handler_sees_only_own_mandate_and_actions(self):
        src = seed()
        visible = filter_sources(src, Actor.handler("han-a", county="county-a"))
        self.assertEqual({r["id"] for r in visible["authority"]},
                         {"contract-A", "revoke-A"})
        self.assertEqual({r["id"] for r in visible["observations"]},
                         {"sess-A", "sess-A-peer"})
        self.assertEqual({r["id"] for r in visible["dispositions"]},
                         {"stop-1", "end-right"})

    def test_county_b_handler_sees_beta_and_draft_only(self):
        visible = filter_sources(seed(), Actor.handler("han-b", county="county-b"))
        self.assertEqual({r["id"] for r in visible["authority"]}, {"contract-B"})
        self.assertEqual({r["id"] for r in visible["observations"]}, {"sess-B"})
        self.assertEqual({r["id"] for r in visible["dispositions"]}, {"draft-b"})

    def test_filtered_report_does_not_leak_other_county_ids(self):
        rep = analyze(seed(), actor=Actor.handler("han-a", county="county-a"))
        blob = json.dumps(rep, ensure_ascii=False)
        self.assertNotIn("beta-q", blob)
        self.assertNotIn("contract-B", blob)
        self.assertIn("alpha-q", blob)

    def test_site_scoped_handler_also_sees_corresponding_contract(self):
        visible = filter_sources(seed(), Actor(name="gw-outer", sites=["outer"]))
        self.assertIn("contract-A", {r["id"] for r in visible["authority"]})
        self.assertIn("alpha-q", identity_index(seed()))
        self.assertEqual({r["id"] for r in visible["observations"]},
                         {"sess-A", "sess-A-peer"})
        # outer 观察点不应看到 inner 的 beta-q。
        self.assertNotIn("sess-B", {r["id"] for r in visible["observations"]})

    def test_direct_access_denied_outside_scope(self):
        src = seed()
        actor = Actor.handler("han-a", county="county-a")
        service.ensure_can_see(src, "stop-1", actor)  # 可见，不抛
        with self.assertRaises(NotAuthorized):
            service.ensure_can_see(src, "draft-b", actor)
        with self.assertRaises(NotAuthorized):
            service.ensure_can_see(src, "contract-B", actor)


class PlanApprovalTests(unittest.TestCase):
    def test_security_lead_cannot_approve_protected_county_b_draft(self):
        svc = Service.load(RECORDS)
        with self.assertRaises(ScopeViolation):
            svc.approve_plan("draft-b", by=Actor.security_lead())
        self.assertFalse(
            next(r for r in svc.sources["dispositions"] if r["id"] == "draft-b")["approved"]
        )
        # 拒绝事件留痕。
        self.assertTrue(any(e["action"] == "approve_denied" and e["target"] == "draft-b"
                             for e in svc.audit))

    def test_forced_override_requires_reason_and_is_recorded(self):
        svc = Service.load(RECORDS)
        with self.assertRaises(Exception):
            svc.approve_plan("draft-b", by="lead", override=True)
        plan = svc.approve_plan("draft-b", by="lead", override=True, reason="专项交接")
        self.assertTrue(plan["approved"])
        self.assertEqual(plan["override_reason"], "专项交接")


class ServiceWorkflowTests(unittest.TestCase):
    def test_register_revoke_observe_order_receipt_and_reload(self):
        svc = Service()
        svc.register_commission("c1", firm="vendor", scope="county-x",
                                device="dev-1", expires=100)
        svc.register_revocation("c1", effective=50)
        svc.record_observation("s1", observation_id="o1", contract="c1",
                               site="zone-x", started=40)
        order = svc.issue_stop_order("c1", ["s1"], at=51)
        svc.record_receipt(order["id"], "s1", at=52, received=58, confirmed_on="zone-x")

        rep = svc.analyze()
        self.assertEqual(rep["authority"]["c1"]["status"], "revoked")
        self.assertEqual(rep["orders"][order["id"]]["verified_state"], "closed")
        self.assertTrue(svc.audit)

        with tempfile.TemporaryDirectory() as directory:
            out = svc.save(directory)
            reloaded = Service.load(out)
            rep2 = reloaded.analyze()
            self.assertEqual(rep2["orders"][order["id"]]["verified_state"], "closed")
            # 落盘资料仍满足“每来源 id 唯一”的读取约束。
            loaded = load_sources(Path(directory))
            self.assertEqual({p.stem for p in Path(directory).glob("*.json")},
                             {"authority", "observations", "dispositions"})
            json.dumps(rep2, ensure_ascii=False)

    def test_duplicate_commission_id_rejected(self):
        svc = Service()
        svc.register_commission("c1", scope="county-x")
        with self.assertRaises(service.ServiceError):
            svc.register_commission("c1", scope="county-y")


class CompatibilityExportTests(unittest.TestCase):
    def test_names_available_from_records_view_lazily(self):
        import records_view
        self.assertTrue(callable(records_view.analyze))
        self.assertIs(records_view.load_sources, load_sources)
        rep = records_view.analyze(seed())
        self.assertEqual(rep["orders"]["stop-1"]["verified_state"], "closed")

    def test_shim_modules_expose_api(self):
        import disposition
        import reconcile
        import review
        self.assertTrue(hasattr(disposition, "Service"))
        self.assertTrue(callable(reconcile.analyze))
        self.assertTrue(callable(review.duty_board))


class CliTests(unittest.TestCase):
    def run_cli(self, *argv):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = service.main(list(argv))
        self.assertEqual(code, 0)
        return buf.getvalue()

    def test_text_report(self):
        out = self.run_cli("--text", "--records", str(RECORDS))
        self.assertIn("alpha-q", out)
        self.assertIn("county-a", out)

    def test_scoped_cli_hides_other_county(self):
        out = self.run_cli("--text", "--records", str(RECORDS), "--scope", "county-a")
        self.assertIn("alpha-q", out)
        self.assertNotIn("beta-q", out)

    def test_trace_cli_json(self):
        out = self.run_cli("--trace", "end-right", "--records", str(RECORDS))
        data = json.loads(out)
        self.assertTrue(data["retrievable"])
        self.assertEqual(data["order"]["id"], "stop-1")


if __name__ == "__main__":
    unittest.main()
