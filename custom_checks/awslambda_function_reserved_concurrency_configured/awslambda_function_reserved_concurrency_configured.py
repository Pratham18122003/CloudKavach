from concurrent.futures import ThreadPoolExecutor

from prowler.lib.check.models import Check, Check_Report_AWS
from prowler.lib.logger import logger
from prowler.providers.aws.services.awslambda.awslambda_client import awslambda_client

_MAX_CONCURRENCY_WORKERS = 10


class awslambda_function_reserved_concurrency_configured(Check):
    """Ensure AWS Lambda functions configure reserved concurrency to prevent quota exhaustion."""

    def _inspect_function(self, function: object, metadata: dict) -> Check_Report_AWS | None:
        regional_client = awslambda_client.regional_clients.get(function.region)
        if regional_client is None:
            return None
        try:
            response = regional_client.get_function_concurrency(
                FunctionName=function.name
            )
        except Exception as error:
            logger.error(
                f"{function.region} -- {error.__class__.__name__}: {error}"
            )
            return None

        reserved = response.get("ReservedConcurrentExecutions")
        report = Check_Report_AWS(metadata=metadata, resource=function)
        if reserved is not None:
            report.status = "PASS"
            report.status_extended = (
                f"Lambda function {function.name} has reserved concurrency set to {reserved}."
            )
        else:
            report.status = "FAIL"
            report.status_extended = (
                f"Lambda function {function.name} does not have reserved concurrency configured, risking account-wide concurrency exhaustion."
            )
        return report

    def execute(self) -> list[Check_Report_AWS]:
        functions = sorted(
            awslambda_client.functions.values(),
            key=lambda fn: (getattr(fn, "region", ""), getattr(fn, "name", "")),
        )
        if not functions:
            return []

        metadata = self.metadata()
        findings: list[Check_Report_AWS] = []
        max_workers = min(_MAX_CONCURRENCY_WORKERS, len(functions))
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            for result in executor.map(
                lambda fn: self._inspect_function(fn, metadata),
                functions,
            ):
                if result is not None:
                    findings.append(result)
        return findings
