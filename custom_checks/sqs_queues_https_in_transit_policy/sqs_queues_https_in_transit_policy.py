from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.providers.aws.services.iam.lib.policy import (
    has_public_principal,
    iam_pattern_matches,
)
from prowler.providers.aws.services.sqs.sqs_client import sqs_client

_REQUIRED_SQS_ACTIONS = ("sqs:SendMessage", "sqs:ReceiveMessage")


def _denies_insecure_transport(statement: dict, resource_arn: str) -> bool:
    """Return True if statement denies unencrypted HTTP for all core SQS data-plane actions."""
    if not isinstance(statement, dict) or statement.get("Effect") != "Deny":
        return False
    if not has_public_principal(statement):
        return False

    not_resources = statement.get("NotResource", [])
    if isinstance(not_resources, str):
        not_resources = [not_resources]
    if any(
        not isinstance(nr, str) or iam_pattern_matches(nr, resource_arn)
        for nr in not_resources
    ):
        return False

    resources = statement.get("Resource", [])
    if isinstance(resources, str):
        resources = [resources]
    if not any(
        isinstance(res, str) and iam_pattern_matches(res, resource_arn)
        for res in resources
    ):
        return False

    if "NotAction" in statement:
        not_actions = statement["NotAction"]
        if isinstance(not_actions, str):
            not_actions = [not_actions]
        for req_action in _REQUIRED_SQS_ACTIONS:
            if any(
                not isinstance(na, str) or iam_pattern_matches(na, req_action)
                for na in not_actions
            ):
                return False
    else:
        actions = statement.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        for req_action in _REQUIRED_SQS_ACTIONS:
            if not any(
                isinstance(act, str) and iam_pattern_matches(act, req_action)
                for act in actions
            ):
                return False

    # IAM conditions are ANDed; any extra condition key narrows the Deny and leaves HTTP open.
    condition = statement.get("Condition", {})
    if not isinstance(condition, dict) or len(condition) != 1:
        return False
    op_name, cond_body = next(iter(condition.items()))
    if op_name not in {"Bool", "BoolIfExists"} or not isinstance(cond_body, dict):
        return False
    if [k.lower() for k in cond_body] != ["aws:securetransport"]:
        return False

    values = next(iter(cond_body.values()))
    if not isinstance(values, list):
        values = [values]
    return any(str(v).lower() == "false" for v in values)


class sqs_queues_https_in_transit_policy(Check):
    """Ensure SQS queue resource policies enforce HTTPS (aws:SecureTransport)."""

    def execute(self) -> list[Check_Report_AWS]:
        findings: list[Check_Report_AWS] = []
        for queue in sqs_client.queues:
            report = Check_Report_AWS(metadata=self.metadata(), resource=queue)
            if not queue.policy:
                report.status = "FAIL"
                report.status_extended = (
                    f"SQS queue {queue.name} does not have a resource policy enforcing HTTPS in transit."
                )
            else:
                report.status = "FAIL"
                report.status_extended = (
                    f"SQS queue {queue.name} policy does not deny non-HTTPS requests via aws:SecureTransport."
                )
                statements = queue.policy.get("Statement", [])
                if not isinstance(statements, list):
                    statements = [statements]
                for statement in statements:
                    if _denies_insecure_transport(statement, queue.arn):
                        report.status = "PASS"
                        report.status_extended = (
                            f"SQS queue {queue.name} enforces HTTPS-only access via aws:SecureTransport."
                        )
                        break
            findings.append(report)
        return findings
