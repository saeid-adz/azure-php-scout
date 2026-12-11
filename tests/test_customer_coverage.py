"""Customer (subscription) coverage and failure reasons are derived from saved rows only."""
import unittest

from azure_php_scout.guest import annotate_customers, classify_reason, scope_note


def sub(identifier, requested, **extra):
    return dict(id=identifier, name="Customer " + identifier, tenantId="t", state="Enabled", discoveryStatus="complete", requested=requested, **extra)


def row(identifier, status, note=""):
    return dict(evidenceSource="guest", subscriptionId=identifier, guestStatus=status, note=note)


class CustomerCoverageTests(unittest.TestCase):
    def test_reasons_are_grouped_and_readable(self):
        self.assertIn("Conditional Access", classify_reason("ERROR: AADSTS53003 blocked by policy"))
        self.assertEqual(classify_reason("Subscription state is Disabled; no guest commands submitted."), "Subscription is disabled")
        self.assertIn("Azure VM Agent", classify_reason("VM must be running with a ready Azure VM Agent. No guest command submitted."))
        self.assertIn("timed out", classify_reason("Run Command timed out after 180s"))
        self.assertIn("permission", classify_reason("(AuthorizationFailed) The client does not have authorization"))

    def test_status_per_customer(self):
        na = scope_note("nemesiis")
        scope = dict(guest=dict(inspection="nemesiis", subscriptionResults=[
            sub("a", 2), sub("b", 2), sub("c", 1), sub("d", 0), sub("e", 2), sub("f", 1),
            dict(sub("g", 0), state="Disabled", discoveryStatus="skipped", error="Subscription state is Disabled; no guest commands submitted."),
            dict(sub("h", 0), discoveryStatus="failed", error="AADSTS53003 Conditional Access")]))
        rows = [row("a", "checked"), row("a", "checked"), row("b", "checked"), row("b", "failed", "AADSTS53003"), row("c", "skipped", na),
                row("e", "failed", "Run Command timed out"), row("e", "skipped", "VM must be running with a ready Azure VM Agent."), row("f", "checked")]
        annotate_customers(rows, scope)
        status = {item["id"]: item["status"] for item in scope["guest"]["subscriptionResults"]}
        self.assertEqual(status, dict(a="scanned", b="partial", c="not_applicable", d="no_vms", e="not_scanned", f="in_progress" if False else "scanned", g="not_scanned", h="not_scanned"))
        reasons = {item["id"]: item["reasons"] for item in scope["guest"]["subscriptionResults"]}
        self.assertEqual(sum(entry["count"] for entry in reasons["e"]), 2)
        self.assertIn("Conditional Access", reasons["h"][0]["reason"])
        self.assertEqual(reasons["g"][0]["reason"], "Subscription is disabled")
        self.assertEqual(scope["guest"]["customerSummary"]["not_scanned"], 3)

    def test_unfinished_customers_are_in_progress_or_waiting(self):
        scope = dict(guest=dict(inspection="php", subscriptionResults=[sub("a", 3), sub("b", 2)]))
        annotate_customers([row("a", "checked")], scope)
        self.assertEqual([item["status"] for item in scope["guest"]["subscriptionResults"]], ["in_progress", "pending"])


if __name__ == "__main__":
    unittest.main()
