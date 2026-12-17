from __future__ import annotations

import ipaddress

from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from spectr import audit
from spectr.config import Settings
from spectr.db.models import Subnet
from spectr.scope import service as scope_service
from spectr.scope.service import ScopeError

from .deps import get_db, get_settings_dep
from .schemas import ScopeApproveRequest, ScopeOut, ScopeRevokeRequest
from .security import require_session

router = APIRouter(prefix="/api/scopes", dependencies=[Depends(require_session)], tags=["scopes"])


def _out(s: Subnet) -> ScopeOut:
    out = ScopeOut.model_validate(s)
    out.address_count = ipaddress.ip_network(s.cidr).num_addresses
    return out


@router.get("", response_model=list[ScopeOut])
def list_scopes(db: Session = Depends(get_db)):
    return [_out(s) for s in db.scalars(select(Subnet).order_by(Subnet.cidr))]


@router.post("", response_model=ScopeOut, status_code=201)
def approve(body: ScopeApproveRequest, db: Session = Depends(get_db), settings: Settings = Depends(get_settings_dep)):
    actor = audit.actor_name(body.operator_label)
    try:
        scope = scope_service.approve_scope(db, settings, body.cidr, body.confirm_cidr, body.label, actor, body.notes)
    except ScopeError as e:
        db.rollback()
        audit.record(db, actor, "scope.approve", "denied", body.cidr, {"code": e.code})
        db.commit()
        raise
    db.flush()
    audit.record(db, actor, "scope.approve", "success", scope.cidr, {"scope_id": scope.id, "label": scope.label})
    db.commit()
    return _out(scope)


@router.post("/{scope_id}/revoke", response_model=ScopeOut)
def revoke(scope_id: int, body: ScopeRevokeRequest, db: Session = Depends(get_db)):
    actor = audit.actor_name(body.operator_label)
    scope = scope_service.revoke_scope(db, scope_id, actor)
    audit.record(db, actor, "scope.revoke", "success", scope.cidr, {"scope_id": scope.id})
    db.commit()
    return _out(scope)
