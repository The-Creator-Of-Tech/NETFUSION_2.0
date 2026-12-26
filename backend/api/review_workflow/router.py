"""Strict, narrow endpoints; legacy automated action routers remain paused."""
from typing import Annotated, Literal
from fastapi import APIRouter
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from services import review_workflow as wf
from api.evidence.compare_router import list_comparisons

router = APIRouter(prefix="/review-workflow", tags=["Human-reviewed workflows"])
Title = Annotated[str, StringConstraints(min_length=1, max_length=160)]
Task = Annotated[str, StringConstraints(min_length=1, max_length=400)]
RecordId = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{32}$")]
Digest = Annotated[str, StringConstraints(pattern=r"^[a-f0-9]{64}$")]

class Request(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)

class Playbook(Request):
    title: Title
    steps: list[Task] = Field(min_length=1, max_length=12)

class Edit(Playbook):
    revision: int = Field(ge=1, le=5001)

class Approval(Request):
    revision: int = Field(ge=1, le=5001)
    digest: Digest

class Rule(Request):
    title: Title
    kind: Literal["all_findings", "new_service", "new_dns_resolution", "dns_failure", "unanswered_syn"]
    minimum: int = Field(ge=1, le=1000)

class Preview(Request):
    rule_id: RecordId
    comparison_id: Digest

class Automation(Request):
    title: Title
    playbook_id: RecordId
    revision: int = Field(ge=1, le=5001)
    rule_id: RecordId

class Run(Request):
    comparison_id: Digest

class Transition(Request):
    action: Literal["start", "complete"]
    note: str = Field(default="", max_length=1200)

class Cancel(Request):
    note: str = Field(min_length=1, max_length=1200)

@router.get("/dashboard")
def dashboard(): return wf.overview()

@router.get("/evidence")
def evidence(): return {**list_comparisons(), "required_engine_version": wf.VERSION}

@router.get("/playbooks")
def playbooks(): return {"playbooks": wf.playbooks()}

@router.post("/playbooks")
def draft(value: Playbook): return wf.draft(value.title, value.steps)

@router.put("/playbooks/{ident}")
def edit(ident: str, value: Edit): return wf.edit(ident, value.revision, value.title, value.steps)

@router.post("/playbooks/{ident}/approve")
def approve(ident: str, value: Approval): return wf.approve(ident, value.revision, value.digest)

@router.get("/rules")
def rules(): return {"rules": wf.list_records("rules")}

@router.post("/rules")
def rule(value: Rule): return wf.create_rule(value.title, value.kind, value.minimum)

@router.post("/rules/evaluate")
def evaluate(value: Preview): return wf.evaluate(value.rule_id, value.comparison_id)

@router.get("/automations")
def automations(): return {"automations": wf.list_records("automations")}

@router.post("/automations")
def automation(value: Automation): return wf.create_automation(value.title, value.playbook_id, value.revision, value.rule_id)

@router.post("/automations/{ident}/run")
def run(ident: str, value: Run): return wf.run(ident, value.comparison_id)

@router.get("/executions")
def executions(): return {"executions": wf.executions()}

@router.get("/executions/{ident}")
def execution(ident: str): return wf.execution(ident)

@router.post("/executions/{ident}/tasks/{number}")
def transition(ident: str, number: int, value: Transition): return wf.transition(ident, number, value.action, value.note)

@router.post("/executions/{ident}/cancel")
def cancel(ident: str, value: Cancel): return wf.cancel(ident, value.note)
