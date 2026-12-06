"""Our calls into hatchet-sdk, against a real client whose network edge is faked.

The backup tests replace our own seams (services._crons, services._enqueue), so these are what
catch an SDK upgrade changing the methods, arguments or return types we rely on.
"""

import base64
import json
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest
from hatchet_sdk.clients.rest.exceptions import NotFoundError
from hatchet_sdk.features.cron import CronTrigger

from foundation.backups import services
from foundation.backups.models import BackupSchedule
from foundation.jobs.hatchet import get_hatchet


def _invented_token() -> str:
    """Shaped like a Hatchet API token (the SDK reads the tenant and addresses from it)."""
    claims = {
        "sub": "00000000-0000-0000-0000-000000000000",
        "server_url": "http://hatchet.invalid",
        "grpc_broadcast_address": "hatchet.invalid:7077",
    }

    def part(data: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(data).encode()).decode().rstrip("=")

    return f"{part({'alg': 'none'})}.{part(claims)}.tests-only"


class FakeCronClient:
    """hatchet.crons, in memory, with the SDK 2 signatures and return type."""

    def __init__(self):
        self.crons: dict[str, CronTrigger] = {}

    def create(self, workflow_name, cron_name, expression, input, additional_metadata, priority):
        now = datetime.now(UTC)
        cron = CronTrigger(
            id=f"cron-{len(self.crons) + 1}",
            created_at=now,
            updated_at=now,
            tenant_id="tenant",
            workflow_id="workflow",
            workflow_version_id="version",
            workflow_name=workflow_name,
            name=cron_name,
            expression=expression,
            input=input,
            additional_metadata=additional_metadata,
            enabled=True,
            method="API",
            priority=priority,
        )
        self.crons[cron.id] = cron
        return cron

    def delete(self, cron_id: str) -> None:
        if cron_id not in self.crons:
            raise NotFoundError(status=404, reason="Not Found")
        del self.crons[cron_id]

    def list(self, *, limit=None, workflow_name=None, **filters) -> list[CronTrigger]:
        return [c for c in self.crons.values() if c.workflow_name == workflow_name][:limit]


@pytest.fixture
def hatchet(monkeypatch):
    """The process's Hatchet client, with its crons and run triggers kept in memory."""
    monkeypatch.setenv("HATCHET_CLIENT_TOKEN", _invented_token())
    client = get_hatchet()
    crons = FakeCronClient()
    runs = []
    monkeypatch.setattr(client, "_cron_client", crons)

    def run_workflow(workflow_name, input, options):
        runs.append((workflow_name, json.loads(input)))
        return SimpleNamespace(workflow_run_id=f"run-{len(runs)}")

    monkeypatch.setattr(client._admin_client, "run_workflow", run_workflow)
    return {"crons": crons, "runs": runs}


def test_the_worker_registers_the_backup_tasks(hatchet):
    from foundation.jobs.registry import discover_tasks

    tasks = discover_tasks()
    assert {t.name for t in tasks} >= {"backup-database", "restore-database"}
    worker = get_hatchet().worker("tests", slots=1, workflows=tasks)
    assert worker.name.endswith("tests")


def test_queueing_a_backup_and_a_restore_triggers_runs_without_waiting(hatchet):
    services._enqueue(7, 42)
    services._enqueue_restore(3)
    assert hatchet["runs"] == [
        ("backup-database", {"schedule_id": 7, "backup_id": 42}),
        ("restore-database", {"restore_id": 3}),
    ]


def test_backup_crons_are_created_listed_and_deleted_through_the_sdk(hatchet, db):
    crons = services.HatchetCrons()
    s = BackupSchedule.objects.create(name="Nightly", cron="0 0 * * *", keep=3)
    cron_id = crons.create(s)
    stored = hatchet["crons"].crons[cron_id]
    assert stored.name == f"backup-schedule-{s.pk}" and stored.expression == "0 0 * * *"
    assert stored.input == {"schedule_id": s.pk, "backup_id": None}
    assert crons.ids() == {cron_id}
    crons.delete(cron_id)
    crons.delete(cron_id)  # already gone: not an error
    assert crons.ids() == set()
