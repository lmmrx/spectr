from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from pydantic import Field

from spectr import audit
from spectr.integrations.service import IntegrationError, describe_kinds

from .schemas import Strict
from .security import ApiError, require_session

router = APIRouter(prefix="/api/integrations", dependencies=[Depends(require_session)], tags=["integrations"])


class IntegrationBody(Strict):
    name: str = Field(min_length=1, max_length=80)
    endpoint: str = Field(min_length=7, max_length=300)
    api_version: str = Field(max_length=60)
    options: dict = Field(default_factory=dict)
    ca_file: str | None = Field(default=None, max_length=500)
    operator_label: str | None = Field(default=None, max_length=80)


class CreateBody(IntegrationBody):
    kind: str = Field(max_length=40)


class CredentialBody(Strict):
    # Values are write-only: they are stored and never returned.
    values: dict[str, str] = Field(max_length=8)
    operator_label: str | None = Field(default=None, max_length=80)


class EnableBody(Strict):
    read_only_confirmed: bool = False
    operator_label: str | None = Field(default=None, max_length=80)


class OperatorBody(Strict):
    operator_label: str | None = Field(default=None, max_length=80)


def _svc(request: Request):
    return request.app.state.integrations


def _run(fn):
    try:
        return fn()
    except IntegrationError as e:
        raise ApiError(e.status, e.code, e.message) from None


@router.get("")
def list_integrations(request: Request):
    return {
        "kinds": describe_kinds(),
        "items": _svc(request).list(),
        "notice": "Integrations are read-only. SPECTR never changes controller or switch configuration.",
    }


@router.post("", status_code=201)
def create(body: CreateBody, request: Request):
    return _run(lambda: _svc(request).create(body.kind, body.name, body.endpoint, body.api_version, body.options,
                                             body.ca_file, audit.actor_name(body.operator_label)))


@router.post("/{iid}")
def update(iid: str, body: IntegrationBody, request: Request):
    return _run(lambda: _svc(request).update(iid, name=body.name, endpoint=body.endpoint, api_version=body.api_version,
                                             options=body.options, ca_file=body.ca_file, actor=audit.actor_name(body.operator_label)))


@router.post("/{iid}/credentials")
def set_credentials(iid: str, body: CredentialBody, request: Request):
    for k, v in body.values.items():
        if len(k) > 40 or len(v) > 1024:
            raise ApiError(422, "validation_error", "Credential value too long.")
    return _run(lambda: _svc(request).set_credentials(iid, body.values, audit.actor_name(body.operator_label)))


@router.post("/{iid}/credentials/delete")
def delete_credentials(iid: str, body: OperatorBody, request: Request):
    return _run(lambda: _svc(request).delete_credentials(iid, audit.actor_name(body.operator_label)))


@router.post("/{iid}/test")
def test(iid: str, body: OperatorBody, request: Request):
    return _run(lambda: _svc(request).test(iid, audit.actor_name(body.operator_label)))


@router.post("/{iid}/enable")
def enable(iid: str, body: EnableBody, request: Request):
    return _run(lambda: _svc(request).set_enabled(iid, True, body.read_only_confirmed, audit.actor_name(body.operator_label)))


@router.post("/{iid}/disable")
def disable(iid: str, body: OperatorBody, request: Request):
    return _run(lambda: _svc(request).set_enabled(iid, False, False, audit.actor_name(body.operator_label)))


@router.post("/{iid}/collect")
def collect(iid: str, body: OperatorBody, request: Request):
    return _run(lambda: _svc(request).collect(iid, audit.actor_name(body.operator_label)))


@router.post("/{iid}/delete")
def delete(iid: str, body: OperatorBody, request: Request):
    _run(lambda: _svc(request).delete(iid, audit.actor_name(body.operator_label)))
    return {"deleted": iid}
