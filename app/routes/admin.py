"""
Admin Routes
Role and platform governance endpoints.
"""

from datetime import datetime, timezone, timedelta
import os
import random
import smtplib
import string
import uuid

from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from fastapi import APIRouter, Depends, HTTPException, Query
from firebase_admin import db
from pydantic import BaseModel

from app.database import log_audit_event
from app.routes.auth import get_current_user, get_user_by_email, hash_password, require_superadmin
from app.utils.rbac import (
    PRIMARY_ROOT_EMAIL,
    PRIMARY_ROOT_FLAG,
    ROLE_INSTITUTION_HEAD,
    ROLE_ROOT_SUPERADMIN,
    ROLE_STUDENT,
    ROLE_TEACHER,
    can_modify_target_role,
    count_root_superadmins,
    is_primary_root_superadmin,
    normalize_role,
)

router = APIRouter(prefix="/api/admin", tags=["admin"])

SMTP_EMAIL = os.getenv("SMTP_EMAIL", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")
PLATFORM_URL = os.getenv("PLATFORM_URL", "https://testslashcoder.netlify.app")


class RoleUpdateRequest(BaseModel):
    email: str
    role: str


class AddTeacherRequest(BaseModel):
    name: str
    email: str


class CreateInstitutionHeadRequest(BaseModel):
    name: str
    email: str


class ReplaceInstitutionHeadRequest(BaseModel):
    mode: str
    old_head_new_role: str
    existing_user_id: str | None = None
    new_head: CreateInstitutionHeadRequest | None = None


class AssignInstitutionHeadRequest(BaseModel):
    mode: str
    existing_user_id: str | None = None
    new_head: CreateInstitutionHeadRequest | None = None


class InstitutionTeacherCreateRequest(BaseModel):
    name: str
    email: str


class InstitutionTeacherUpdateRequest(BaseModel):
    name: str | None = None
    email: str | None = None


class RoleActionRequest(BaseModel):
    user_id: str


class InstitutionCreateRequest(BaseModel):
    name: str
    code: str
    email: str | None = None
    phone: str | None = None
    website: str | None = None
    address: str | None = None
    teacher_limit: int
    head_mode: str
    head_user_id: str | None = None
    head_name: str | None = None
    head_email: str | None = None
    trial_days: int | None = None


class InstitutionUpdateRequest(BaseModel):
    name: str | None = None
    code: str | None = None
    email: str | None = None
    phone: str | None = None
    website: str | None = None
    address: str | None = None
    status: str | None = None
    teacher_limit: int | None = None


class TrialUpdateRequest(BaseModel):
    duration_days: int | None = None


class AuditLogQuery(BaseModel):
    page: int = 1
    limit: int = 20
    q: str | None = None
    user_id: str | None = None
    action: str | None = None
    status: str | None = None
    from_date: str | None = None
    to_date: str | None = None


def utcnow_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _all_institutions() -> dict:
    return db.reference("/institutions").get() or {}


def _institution_by_code(code: str, exclude_id: str | None = None):
    target = (code or "").strip().upper()
    for inst_id, inst in _all_institutions().items():
        if exclude_id and inst_id == exclude_id:
            continue
        if (inst.get("code") or "").strip().upper() == target:
            item = dict(inst)
            item["id"] = inst_id
            return item
    return None


def _institution_by_id(inst_id: str):
    inst = db.reference(f"/institutions/{inst_id}").get()
    if not inst:
        return None
    data = dict(inst)
    data["id"] = inst_id
    return data


def _teacher_limit(value: int | None) -> int:
    try:
        limit = int(value or 0)
    except Exception:
        limit = 0
    if limit < 1:
        raise HTTPException(status_code=400, detail="Teacher limit must be at least 1.")
    return limit


def _institution_users(institution_id: str, roles: set[str] | None = None) -> list[dict]:
    rows = []
    for user_id, user_data in _all_users().items():
        if user_data.get("institution_id") != institution_id:
            continue
        role = normalize_role(user_data.get("role"))
        if roles and role not in roles:
            continue
        rows.append({"id": user_id, **user_data, "role": role})
    return rows


def _institution_teacher_rows(institution_id: str) -> list[dict]:
    return [
        user
        for user in _institution_users(institution_id, {ROLE_TEACHER})
        if not user.get("deleted_at")
    ]


def _decorate_institution(inst_id: str, institution: dict) -> dict:
    data = {"id": inst_id, **dict(institution or {})}
    teachers = _institution_teacher_rows(inst_id)
    head = _user_by_id(data.get("head_user_id")) if data.get("head_user_id") else None
    data["teacher_count"] = len(teachers)
    data["teacher_limit"] = int(data.get("teacher_limit") or 0)
    data["head"] = (
        {
            "id": head.get("id"),
            "name": head.get("name"),
            "email": head.get("email"),
            "role": head.get("role"),
        }
        if head and not head.get("deleted_at")
        else None
    )
    data["trial"] = _normalized_trial_payload(data)
    return data


def _assert_institution_head_capacity(institution_id: str):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")
    teacher_limit = int(institution.get("teacher_limit") or 0)
    teacher_count = len(_institution_teacher_rows(institution_id))
    if teacher_count >= teacher_limit:
        raise HTTPException(
            status_code=400,
            detail=f"Teacher limit reached for this institution ({teacher_count}/{teacher_limit}).",
        )
    return institution, teacher_count, teacher_limit


def _ensure_head_assignable(target_user: dict, institution_id: str):
    role = normalize_role(target_user.get("role"))
    if role == ROLE_ROOT_SUPERADMIN:
        raise HTTPException(status_code=400, detail="Root superadmin cannot be assigned as an institution head.")
    other_institution_id = target_user.get("institution_id")
    if role == ROLE_INSTITUTION_HEAD and other_institution_id and other_institution_id != institution_id:
        raise HTTPException(status_code=400, detail="User already heads another institution.")


def _prepare_teacher_user_record(name: str, email: str, password: str, institution: dict, actor: dict) -> tuple[str, dict]:
    user_id = str(uuid.uuid4())
    user_data = {
        "name": name,
        "email": email,
        "password_hash": hash_password(password),
        "role": ROLE_TEACHER,
        PRIMARY_ROOT_FLAG: False,
        "auth_provider": "email",
        "created_by": actor.get("email"),
        "created_at": utcnow_iso(),
        "institution_id": institution["id"],
        "institution_name": institution.get("name"),
    }
    return user_id, user_data


def _create_teacher_account(name: str, email: str, institution: dict, actor: dict) -> dict:
    existing = get_user_by_email(email)
    if existing:
        raise HTTPException(status_code=400, detail="A user with this email already exists.")
    password = generate_password()
    user_id, user_data = _prepare_teacher_user_record(name, email, password, institution, actor)
    db.reference(f"/users/{user_id}").set(user_data)
    log_audit_event(
        user_id=actor["id"],
        action="teacher_created",
        resource_id=user_id,
        metadata={
            "institution_id": institution["id"],
            "institution_name": institution.get("name"),
            "to_role": ROLE_TEACHER,
        },
    )
    email_sent = send_teacher_welcome_email(email, name, password)
    return {
        "message": "Teacher account created successfully.",
        "email_sent": email_sent,
        "generated_password": password,
        "user": {
            "id": user_id,
            "name": name,
            "email": email,
            "role": ROLE_TEACHER,
            "institution_id": institution["id"],
            "institution_name": institution.get("name"),
        },
    }


def _assign_user_as_institution_head(user: dict, institution: dict, actor: dict):
    _ensure_head_assignable(user, institution["id"])
    updates = {
        "role": ROLE_INSTITUTION_HEAD,
        "institution_id": institution["id"],
        "institution_name": institution.get("name"),
        "updated_at": utcnow_iso(),
    }
    db.reference(f"/users/{user['id']}").update(updates)
    db.reference(f"/institutions/{institution['id']}").update({
        "head_user_id": user["id"],
        "updated_at": utcnow_iso(),
    })
    log_audit_event(
        user_id=actor["id"],
        action="institution_head_assigned",
        resource_id=institution["id"],
        metadata={
            "institution_id": institution["id"],
            "head_user_id": user["id"],
            "head_email": user.get("email"),
        },
    )
    updated_user = _user_by_id(user["id"])
    return updated_user


def _create_institution_head_account(name: str, email: str, institution: dict, actor: dict):
    existing = get_user_by_email(email)
    if existing:
        existing_user = _user_by_id(existing["id"])
        if not existing_user:
            raise HTTPException(status_code=404, detail="Existing user was not found.")
        return {
            "user": _assign_user_as_institution_head(existing_user, institution, actor),
            "reused_existing_user": True,
        }
    password = generate_password()
    user_id = str(uuid.uuid4())
    user_data = {
        "name": name,
        "email": email,
        "password_hash": hash_password(password),
        "role": ROLE_INSTITUTION_HEAD,
        PRIMARY_ROOT_FLAG: False,
        "auth_provider": "email",
        "created_by": actor.get("email"),
        "created_at": utcnow_iso(),
        "updated_at": utcnow_iso(),
        "institution_id": institution["id"],
        "institution_name": institution.get("name"),
    }
    db.reference(f"/users/{user_id}").set(user_data)
    db.reference(f"/institutions/{institution['id']}").update({
        "head_user_id": user_id,
        "updated_at": utcnow_iso(),
    })
    email_sent = send_teacher_welcome_email(email, name, password)
    log_audit_event(
        user_id=actor["id"],
        action="institution_head_created",
        resource_id=institution["id"],
        metadata={
            "institution_id": institution["id"],
            "head_user_id": user_id,
            "head_email": email,
        },
    )
    return {
        "user": {
            "id": user_id,
            "name": name,
            "email": email,
            "role": ROLE_INSTITUTION_HEAD,
            "institution_id": institution["id"],
            "institution_name": institution.get("name"),
        },
        "generated_password": password,
        "email_sent": email_sent,
    }


def _normalize_status(value: str | None) -> str:
    status = (value or "active").strip().lower()
    return status if status in {"active", "inactive", "archived"} else "active"


def _normalize_trial_status(value: str | None) -> str:
    status = (value or "inactive").strip().lower()
    return status if status in {"inactive", "active", "ended"} else "inactive"


def _trial_window(duration_days: int | None = None) -> tuple[str, str]:
    days = int(duration_days or 14)
    if days < 1:
        raise HTTPException(status_code=400, detail="Trial duration must be at least 1 day.")
    started_at = utcnow_iso()
    ends_at = (datetime.now(timezone.utc) + timedelta(days=days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    return started_at, ends_at


def _parse_iso(value: str | None):
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed
    except Exception:
        return None


def _normalized_trial_payload(institution: dict) -> dict:
    return {
        "status": _normalize_trial_status(institution.get("trial_status")),
        "started_at": institution.get("trial_started_at"),
        "ends_at": institution.get("trial_ends_at"),
        "started_by": institution.get("trial_started_by"),
        "ended_at": institution.get("trial_ended_at"),
        "ended_by": institution.get("trial_ended_by"),
    }


def require_root_superadmin(current_user: dict = Depends(require_superadmin)) -> dict:
    if normalize_role(current_user.get("role")) != ROLE_ROOT_SUPERADMIN:
        raise HTTPException(status_code=403, detail="Root superadmin access required.")
    return current_user


def require_institution_head(current_user: dict = Depends(get_current_user)) -> dict:
    role = normalize_role(current_user.get("role"))
    if role != ROLE_INSTITUTION_HEAD:
        raise HTTPException(status_code=403, detail="Institution head access required.")
    institution_id = current_user.get("institution_id")
    if not institution_id:
        raise HTTPException(status_code=403, detail="Institution head is not linked to an institution.")
    current_user["role"] = role
    return current_user


def _require_trial_read_access(current_user: dict = Depends(get_current_user)) -> dict:
    role = normalize_role(current_user.get("role"))
    if role not in {ROLE_ROOT_SUPERADMIN, ROLE_INSTITUTION_HEAD}:
        raise HTTPException(status_code=403, detail="Insufficient access.")
    current_user["role"] = role
    return current_user


def _all_users() -> dict:
    return db.reference("/users").get() or {}


def _user_by_id(user_id: str) -> dict | None:
    data = db.reference(f"/users/{user_id}").get()
    if not data:
        return None
    data = dict(data)
    data["id"] = user_id
    data["role"] = normalize_role(data.get("role"))
    return data


def _user_by_email(email: str) -> tuple[str | None, dict | None]:
    target = (email or "").strip().lower()
    for uid, data in _all_users().items():
        if (data.get("email") or "").strip().lower() == target:
            user = dict(data)
            user["id"] = uid
            user["role"] = normalize_role(user.get("role"))
            return uid, user
    return None, None


def _assert_not_primary_root(target_user: dict):
    if is_primary_root_superadmin(target_user):
        raise HTTPException(status_code=403, detail="Operation not allowed on primary root superadmin")


def _ensure_not_last_root_removal(target_user: dict, new_role: str | None = None):
    target_is_root = normalize_role(target_user.get("role")) == ROLE_ROOT_SUPERADMIN
    removing_root = target_is_root and (new_role is None or normalize_role(new_role) != ROLE_ROOT_SUPERADMIN)
    if not removing_root:
        return

    users = _all_users()
    roots = count_root_superadmins(users)
    if roots <= 1:
        raise HTTPException(status_code=400, detail="Operation blocked: system must have at least one root_superadmin")


def _can_modify_user(actor: dict, target: dict):
    actor_role = normalize_role(actor.get("role"))
    target_role = normalize_role(target.get("role"))
    if actor_role == ROLE_ROOT_SUPERADMIN and target_role == ROLE_ROOT_SUPERADMIN:
        return
    if not can_modify_target_role(actor_role, target_role):
        raise HTTPException(status_code=403, detail="Insufficient role hierarchy to modify target user")


def _set_role(actor: dict, target: dict, new_role: str):
    actor_role = normalize_role(actor.get("role"))
    old_role = normalize_role(target.get("role"))
    new_role = normalize_role(new_role)

    if old_role == new_role:
        return target

    _assert_not_primary_root(target)
    _ensure_not_last_root_removal(target, new_role)

    if actor_role != ROLE_ROOT_SUPERADMIN:
        raise HTTPException(status_code=403, detail="Only root superadmin can change user roles.")

    _can_modify_user(actor, target)

    db.reference(f"/users/{target['id']}").update({"role": new_role})

    action = "role_assignment" if new_role in {ROLE_TEACHER, ROLE_INSTITUTION_HEAD, ROLE_ROOT_SUPERADMIN} and old_role != new_role else "role_revocation"
    log_audit_event(
        user_id=actor["id"],
        action=action,
        resource_id=target["id"],
        metadata={"from_role": old_role, "to_role": new_role},
    )

    target["role"] = new_role
    return target


def generate_password(length: int = 12) -> str:
    chars = string.ascii_letters + string.digits + "!@#$%"
    password = [
        random.choice(string.ascii_uppercase),
        random.choice(string.ascii_lowercase),
        random.choice(string.digits),
        random.choice("!@#$%"),
    ]
    password += random.choices(chars, k=length - 4)
    random.shuffle(password)
    return "".join(password)


def send_teacher_welcome_email(to_email: str, name: str, password: str) -> bool:
    try:
        msg = MIMEMultipart("alternative")
        msg["Subject"] = "Welcome to SlashCoder - Your Teacher Account is Ready"
        msg["From"] = f"SlashCoder Platform <{SMTP_EMAIL}>"
        msg["To"] = to_email

        html = f"""
<!DOCTYPE html>
<html>
<body style=\"font-family: Arial, sans-serif;\">
  <h2>Welcome to SlashCoder</h2>
  <p>Hi {name}, your teacher account has been created.</p>
  <p><b>Email:</b> {to_email}</p>
  <p><b>Password:</b> {password}</p>
  <p><a href=\"{PLATFORM_URL}\">Login to SlashCoder</a></p>
</body>
</html>
"""
        msg.attach(MIMEText(html, "html"))

        with smtplib.SMTP_SSL("smtp.gmail.com", 465) as server:
            server.login(SMTP_EMAIL, SMTP_PASSWORD)
            server.sendmail(SMTP_EMAIL, to_email, msg.as_string())

        return True
    except Exception as e:
        print(f"[EMAIL ERROR] Failed to send to {to_email}: {e}")
        return False


@router.get("/users/search")
def search_user_by_email(email: str = Query(...), current_user: dict = Depends(require_root_superadmin)):
    user_id, user_data = _user_by_email(email)
    if not user_id:
        raise HTTPException(status_code=404, detail="User not found.")
    return {
        "id": user_id,
        "name": user_data.get("name"),
        "email": user_data.get("email"),
        "role": normalize_role(user_data.get("role")),
        "created_at": user_data.get("created_at"),
        "auth_provider": user_data.get("auth_provider", "email"),
        "institution_id": user_data.get("institution_id"),
        "institution_name": user_data.get("institution_name"),
        PRIMARY_ROOT_FLAG: bool(user_data.get(PRIMARY_ROOT_FLAG)),
    }


@router.get("/users")
def get_all_users(current_user: dict = Depends(require_root_superadmin)):
    all_users = _all_users()
    result = []
    for user_id, user_data in all_users.items():
        role = normalize_role(user_data.get("role"))
        result.append(
            {
                "id": user_id,
                "name": user_data.get("name"),
                "email": user_data.get("email"),
                "role": role,
                "created_at": user_data.get("created_at"),
                "auth_provider": user_data.get("auth_provider", "email"),
                "institution_id": user_data.get("institution_id"),
                "institution_name": user_data.get("institution_name"),
                PRIMARY_ROOT_FLAG: bool(user_data.get(PRIMARY_ROOT_FLAG)),
            }
        )
    result.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return result


@router.post("/add-teacher")
def add_teacher(data: AddTeacherRequest, current_user: dict = Depends(require_root_superadmin)):
    existing = get_user_by_email(data.email)
    if existing:
        raise HTTPException(status_code=400, detail="A user with this email already exists.")

    password = generate_password()
    user_id = str(uuid.uuid4())
    user_data = {
        "name": data.name,
        "email": data.email,
        "password_hash": hash_password(password),
        "role": ROLE_TEACHER,
        PRIMARY_ROOT_FLAG: False,
        "auth_provider": "email",
        "created_by": current_user.get("email"),
        "created_at": utcnow_iso(),
        "updated_at": utcnow_iso(),
    }

    db.reference(f"/users/{user_id}").set(user_data)

    log_audit_event(
        user_id=current_user["id"],
        action="role_assignment",
        resource_id=user_id,
        metadata={"from_role": None, "to_role": ROLE_TEACHER, "reason": "add_teacher"},
    )

    email_sent = send_teacher_welcome_email(data.email, data.name, password)

    return {
        "message": "Teacher account created successfully.",
        "email_sent": email_sent,
        "generated_password": password,
        "user": {
            "id": user_id,
            "name": data.name,
            "email": data.email,
            "role": ROLE_TEACHER,
        },
    }


@router.delete("/users/{user_id}")
def delete_user(user_id: str, current_user: dict = Depends(require_root_superadmin)):
    user_ref = db.reference(f"/users/{user_id}")
    target_user = user_ref.get()

    if not target_user:
        raise HTTPException(status_code=404, detail="User not found.")

    target = dict(target_user)
    target["id"] = user_id
    target["role"] = normalize_role(target.get("role"))

    _assert_not_primary_root(target)
    _ensure_not_last_root_removal(target, None)

    if user_id == current_user.get("id"):
        raise HTTPException(status_code=403, detail="You cannot delete your own account.")

    user_ref.delete()

    log_audit_event(
        user_id=current_user["id"],
        action="role_revocation",
        resource_id=user_id,
        metadata={"deleted_user_role": target.get("role")},
    )

    return {
        "message": "User deleted successfully.",
        "deleted_user": {
            "id": user_id,
            "name": target.get("name"),
            "email": target.get("email"),
            "role": target.get("role"),
        },
    }


@router.patch("/users/role")
def update_user_role(data: RoleUpdateRequest, current_user: dict = Depends(require_superadmin)):
    target_id, target_user = _user_by_email(data.email)
    if not target_id:
        raise HTTPException(status_code=404, detail="User not found.")

    new_role = normalize_role(data.role)
    if new_role not in {ROLE_STUDENT, ROLE_TEACHER, ROLE_ROOT_SUPERADMIN}:
        raise HTTPException(status_code=400, detail=f"Invalid role '{data.role}'.")

    updated = _set_role(current_user, target_user, new_role)

    return {
        "message": "Role updated successfully.",
        "user": {
            "id": updated["id"],
            "name": updated.get("name"),
            "email": updated.get("email"),
            "role": updated.get("role"),
        },
    }


@router.post("/users/{user_id}/assign-teacher")
def assign_teacher(user_id: str, current_user: dict = Depends(require_superadmin)):
    target = _user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    updated = _set_role(current_user, target, ROLE_TEACHER)
    return {"message": "Teacher role assigned successfully.", "user_id": updated["id"], "role": updated["role"]}


@router.post("/users/{user_id}/revoke-teacher")
def revoke_teacher(user_id: str, current_user: dict = Depends(require_superadmin)):
    target = _user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    updated = _set_role(current_user, target, ROLE_STUDENT)
    return {"message": "Teacher role revoked successfully.", "user_id": updated["id"], "role": updated["role"]}


@router.post("/users/{user_id}/assign-root-superadmin")
def assign_root_superadmin(user_id: str, current_user: dict = Depends(require_root_superadmin)):
    target = _user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    updated = _set_role(current_user, target, ROLE_ROOT_SUPERADMIN)
    return {"message": "Root superadmin assigned successfully.", "user_id": updated["id"], "role": updated["role"]}


@router.post("/users/{user_id}/revoke-root-superadmin")
def revoke_root_superadmin(user_id: str, current_user: dict = Depends(require_root_superadmin)):
    target = _user_by_id(user_id)
    if not target:
        raise HTTPException(status_code=404, detail="User not found.")
    updated = _set_role(current_user, target, ROLE_STUDENT)
    return {"message": "Root superadmin revoked successfully.", "user_id": updated["id"], "role": updated["role"]}


@router.get("/submissions")
def get_all_submissions(limit: int = 100, current_user: dict = Depends(require_root_superadmin)):
    all_subs = db.reference("/submissions").get() or {}
    all_users = db.reference("/users").get() or {}
    all_questions = db.reference("/questions").get() or {}

    user_map = {uid: u for uid, u in all_users.items()}
    question_map = {qid: q for qid, q in all_questions.items()}

    result = []
    for sub_id, sub in all_subs.items():
        student = user_map.get(sub.get("student_id"), {})
        question = question_map.get(sub.get("question_id"), {})
        result.append(
            {
                "id": sub_id,
                "student_name": student.get("name", "Unknown"),
                "student_email": student.get("email", ""),
                "question_title": question.get("title", "Unknown"),
                "test_id": sub.get("test_id"),
                "language": sub.get("language"),
                "score": sub.get("score"),
                "passed": sub.get("passed"),
                "total": sub.get("total"),
                "submitted_at": sub.get("submitted_at"),
            }
        )

    result.sort(key=lambda x: x.get("submitted_at") or "", reverse=True)
    return result[:limit]


@router.get("/analytics")
def get_platform_analytics(current_user: dict = Depends(require_root_superadmin)):
    all_users = _all_users()
    all_tests = db.reference("/tests").get() or {}
    all_questions = db.reference("/questions").get() or {}
    all_submissions = db.reference("/submissions").get() or {}

    role_counts = {ROLE_STUDENT: 0, ROLE_TEACHER: 0, ROLE_INSTITUTION_HEAD: 0, ROLE_ROOT_SUPERADMIN: 0}
    for u in all_users.values():
        role = normalize_role(u.get("role"))
        role_counts[role] = role_counts.get(role, 0) + 1

    active_tests = sum(1 for t in all_tests.values() if t.get("is_active"))
    inactive_tests = len(all_tests) - active_tests

    lang_counts = {}
    for s in all_submissions.values():
        lang = s.get("language", "unknown")
        lang_counts[lang] = lang_counts.get(lang, 0) + 1

    scores = [s.get("score", 0) for s in all_submissions.values() if s.get("score") is not None]
    avg_score = round(sum(scores) / len(scores), 2) if scores else 0

    return {
        "users": {
            "total": len(all_users),
            "students": role_counts.get(ROLE_STUDENT, 0),
            "teachers": role_counts.get(ROLE_TEACHER, 0),
            "institution_heads": role_counts.get(ROLE_INSTITUTION_HEAD, 0),
            "root_superadmins": role_counts.get(ROLE_ROOT_SUPERADMIN, 0),
        },
        "tests": {
            "total": len(all_tests),
            "active": active_tests,
            "inactive": inactive_tests,
        },
        "questions": {
            "total": len(all_questions),
        },
        "submissions": {
            "total": len(all_submissions),
            "average_score": avg_score,
            "by_language": lang_counts,
        },
    }


@router.get("/assessment-monitoring")
def get_assessment_monitoring(current_user: dict = Depends(require_superadmin)):
    tests = db.reference("/tests").get() or {}
    users = _all_users()
    attempts = db.reference("/attempts").get() or {}
    submissions = db.reference("/submissions").get() or {}

    rows = []
    now = datetime.now(timezone.utc)
    for test_id, test in tests.items():
        session_id = test.get("current_session_id")
        session_attempts = (attempts.get(test_id, {}) or {}).get(session_id, {}) if session_id else {}
        related_submissions = [s for s in submissions.values() if s.get("test_id") == test_id and (not session_id or s.get("session_id") == session_id)]
        participant_ids = {s.get("student_id") for s in related_submissions if s.get("student_id")}
        participant_ids.update(student_id for student_id in session_attempts.keys())
        active_students = []
        tab_switch_count = 0
        paste_count = 0
        for student_id, attempt in session_attempts.items():
            if attempt.get("forfeited") or attempt.get("submitted"):
                continue
            active_students.append({
                "student_id": student_id,
                "student_name": users.get(student_id, {}).get("name") or "Unknown",
                "started_at": attempt.get("started_at"),
            })
            tab_switch_count += int(attempt.get("tab_switches") or 0)
            paste_count += int(attempt.get("paste_count") or 0)

        status = "scheduled"
        start_dt = _parse_iso(test.get("start_date"))
        end_dt = _parse_iso(test.get("end_date"))
        if test.get("is_active") and active_students:
            status = "running"
        elif end_dt and end_dt < now:
            status = "completed"
        elif start_dt and start_dt > now:
            status = "scheduled"

        rows.append({
            "id": test_id,
            "name": test.get("title"),
            "institution_id": test.get("institution_id"),
            "institution": test.get("institution_name") or test.get("institution_id") or "N/A",
            "participants": len(participant_ids),
            "start_time": test.get("start_date"),
            "end_time": test.get("end_date"),
            "status": status,
            "active_students": active_students,
            "submission_count": len(related_submissions),
            "tab_switch_count": tab_switch_count,
            "paste_count": paste_count,
            "forfeit_count": sum(1 for a in session_attempts.values() if a.get("forfeited")),
            "risk_level": "high" if sum(1 for a in session_attempts.values() if a.get("forfeited")) > 0 or tab_switch_count > 5 else "medium" if tab_switch_count > 0 or paste_count > 0 else "low",
        })

    rows.sort(key=lambda x: (x.get("status") != "running", x.get("start_time") or ""), reverse=False)
    return {
        "running": [row for row in rows if row["status"] == "running"],
        "scheduled": [row for row in rows if row["status"] == "scheduled"],
        "completed": [row for row in rows if row["status"] == "completed"],
    }


@router.get("/overview")
def get_overview_dashboard(current_user: dict = Depends(require_superadmin)):
    all_users = _all_users()
    all_tests = db.reference("/tests").get() or {}
    all_submissions = db.reference("/submissions").get() or {}
    all_attempts = db.reference("/attempts").get() or {}
    all_institutions = _all_institutions()
    all_audits = db.reference("/audit_logs").get() or {}

    institutions = [
        {"id": iid, **data}
        for iid, data in all_institutions.items()
        if not data.get("deleted_at")
    ]
    students = [u for u in all_users.values() if normalize_role(u.get("role")) == ROLE_STUDENT]
    faculty = [u for u in all_users.values() if normalize_role(u.get("role")) in {ROLE_TEACHER, ROLE_INSTITUTION_HEAD, ROLE_ROOT_SUPERADMIN}]
    assessments = [t for t in all_tests.values() if not t.get("deleted_at")]
    active_users = sum(1 for u in all_users.values() if u.get("last_seen_at"))
    running_assessments = sum(1 for t in assessments if t.get("is_active"))
    submissions_today = 0
    violations_today = 0
    today = datetime.now(timezone.utc).date().isoformat()
    recent_events = []

    for sub_id, sub in all_submissions.items():
        if str(sub.get("submitted_at") or "").startswith(today):
            submissions_today += 1
        recent_events.append({
            "id": sub_id,
            "type": "assessment_submitted",
            "title": f"Assessment submitted by {sub.get('student_id', 'unknown')}",
            "timestamp": sub.get("submitted_at"),
            "metadata": sub,
        })

    for test_id, test in all_tests.items():
        for sid, session in (all_attempts.get(test_id, {}) or {}).items():
            if not isinstance(session, dict):
                continue
            for student_id, attempt in session.items():
                if not isinstance(attempt, dict):
                    continue
                if attempt.get("forfeited"):
                    violations_today += 1
                    recent_events.append({
                        "id": f"{test_id}:{sid}:{student_id}",
                        "type": "violation",
                        "title": f"Violation recorded for {student_id}",
                        "timestamp": attempt.get("forfeited_at") or attempt.get("last_tab_switch_at"),
                        "metadata": attempt,
                    })

    for uid, user in all_users.items():
        recent_events.append({
            "id": uid,
            "type": "user_created",
            "title": f"User created: {user.get('name') or user.get('email')}",
            "timestamp": user.get("created_at"),
            "metadata": user,
        })

    recent_events = [event for event in recent_events if event.get("timestamp")]
    recent_events.sort(key=lambda x: x.get("timestamp") or "", reverse=True)

    alerts = {
        "assessment": [],
        "security": [],
        "system": [],
    }
    if running_assessments == 0:
        alerts["assessment"].append("No assessments are currently running.")
    if violations_today > 0:
        alerts["security"].append(f"{violations_today} violations recorded today.")
    if not all_institutions:
        alerts["system"].append("No institutions configured yet.")

    return {
        "snapshot": {
            "institutions": len(institutions),
            "students": len(students),
            "faculty": len(faculty),
            "assessments": len(assessments),
        },
        "live_activity": {
            "active_users": active_users,
            "running_assessments": running_assessments,
            "submissions_today": submissions_today,
            "violations_today": violations_today,
        },
        "alerts": alerts,
        "recent_activity": recent_events[:20],
    }


@router.get("/root/tests-overview")
def get_root_tests_overview(current_user: dict = Depends(require_root_superadmin)):
    all_tests = db.reference("/tests").get() or {}
    all_users = _all_users()
    all_questions = db.reference("/questions").get() or {}
    all_submissions = db.reference("/submissions").get() or {}

    tests = []
    tests_by_teacher = {}

    for test_id, test in all_tests.items():
        teacher_id = test.get("teacher_id") or test.get("created_by")
        teacher = all_users.get(teacher_id, {}) if teacher_id else {}
        question_count = sum(1 for q in all_questions.values() if q.get("test_id") == test_id)
        submission_count = sum(1 for s in all_submissions.values() if s.get("test_id") == test_id)

        row = {
            "id": test_id,
            "title": test.get("title"),
            "description": test.get("description"),
            "is_active": bool(test.get("is_active")),
            "created_at": test.get("created_at"),
            "assessment_id": test.get("assessment_id", ""),
            "duration_minutes": test.get("duration_minutes", 60),
            "teacher_id": teacher_id,
            "teacher_name": teacher.get("name") or "Unknown",
            "teacher_email": teacher.get("email") or "",
            "question_count": question_count,
            "submission_count": submission_count,
        }
        tests.append(row)

        key = teacher_id or "unknown"
        if key not in tests_by_teacher:
            tests_by_teacher[key] = {
                "teacher_id": teacher_id,
                "teacher_name": teacher.get("name") or "Unknown",
                "teacher_email": teacher.get("email") or "",
                "tests_created": 0,
                "total_questions": 0,
                "total_submissions": 0,
            }
        tests_by_teacher[key]["tests_created"] += 1
        tests_by_teacher[key]["total_questions"] += question_count
        tests_by_teacher[key]["total_submissions"] += submission_count

    tests.sort(key=lambda t: t.get("created_at") or "", reverse=True)
    teacher_rows = sorted(
        tests_by_teacher.values(),
        key=lambda t: (t.get("tests_created", 0), t.get("teacher_name") or ""),
        reverse=True,
    )

    return {
        "totals": {
            "tests": len(tests),
            "teachers_with_tests": len([x for x in teacher_rows if x.get("teacher_id")]),
            "questions": sum(t.get("question_count", 0) for t in tests),
            "submissions": sum(t.get("submission_count", 0) for t in tests),
        },
        "teachers": teacher_rows,
        "tests": tests,
    }


@router.get("/institutions")
def list_institutions(current_user: dict = Depends(require_superadmin)):
    institutions = []
    for inst_id, inst in _all_institutions().items():
        if inst.get("deleted_at"):
            continue
        institutions.append(_decorate_institution(inst_id, inst))
    institutions.sort(key=lambda x: x.get("created_at") or "", reverse=True)
    return institutions


@router.get("/institutions/{institution_id}")
def get_institution(institution_id: str, current_user: dict = Depends(require_superadmin)):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")
    return _decorate_institution(institution_id, institution)


@router.get("/institutions/{institution_id}/trial")
def get_institution_trial(
    institution_id: str,
    current_user: dict = Depends(_require_trial_read_access),
):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")
    if normalize_role(current_user.get("role")) == ROLE_INSTITUTION_HEAD and current_user.get("institution_id") != institution_id:
        raise HTTPException(status_code=403, detail="Institution head can only view their own institution trial.")
    return {
        "institution_id": institution_id,
        "trial": _normalized_trial_payload(institution),
    }


@router.post("/institutions")
def create_institution(data: InstitutionCreateRequest, current_user: dict = Depends(require_root_superadmin)):
    name = (data.name or "").strip()
    code = (data.code or "").strip().upper()
    teacher_limit = _teacher_limit(data.teacher_limit)
    head_mode = (data.head_mode or "").strip().lower()
    if not name:
        raise HTTPException(status_code=400, detail="Institution name is required.")
    if not code:
        raise HTTPException(status_code=400, detail="Institution code is required.")
    if _institution_by_code(code):
        raise HTTPException(status_code=400, detail="Institution code already exists.")
    if head_mode not in {"new", "existing"}:
        raise HTTPException(status_code=400, detail="Head mode must be either 'new' or 'existing'.")

    inst_id = str(uuid.uuid4())
    now = utcnow_iso()
    institution = {
        "name": name,
        "code": code,
        "email": (data.email or "").strip() or None,
        "phone": (data.phone or "").strip() or None,
        "website": (data.website or "").strip() or None,
        "address": (data.address or "").strip() or None,
        "teacher_limit": teacher_limit,
        "head_user_id": None,
        "status": "active",
        "created_at": now,
        "updated_at": now,
    }
    db.reference(f"/institutions/{inst_id}").set(institution)

    head_result = None
    institution_with_id = {"id": inst_id, **institution}
    if head_mode == "new":
        head_name = (data.head_name or "").strip()
        head_email = (data.head_email or "").strip().lower()
        if not head_name or not head_email:
            raise HTTPException(status_code=400, detail="Head name and email are required when creating a new institution head.")
        head_result = _create_institution_head_account(head_name, head_email, institution_with_id, current_user)
    else:
        head_user_id = (data.head_user_id or "").strip()
        if not head_user_id:
            raise HTTPException(status_code=400, detail="Head user id is required when assigning an existing user.")
        head_user = _user_by_id(head_user_id)
        if not head_user:
            raise HTTPException(status_code=404, detail="Selected head user was not found.")
        head_result = {"user": _assign_user_as_institution_head(head_user, institution_with_id, current_user)}

    log_audit_event(
        user_id=current_user["id"],
        action="institution_created",
        resource_id=inst_id,
        metadata={"institution": institution, "head_mode": head_mode},
    )
    return {
        **_decorate_institution(inst_id, institution),
        "head_setup": head_result,
    }


@router.post("/institutions/{institution_id}/trial/start")
def start_institution_trial(
    institution_id: str,
    data: TrialUpdateRequest | None = None,
    current_user: dict = Depends(require_root_superadmin),
):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")

    duration_days = data.duration_days if data else None
    started_at, ends_at = _trial_window(duration_days)
    now = utcnow_iso()
    db.reference(f"/institutions/{institution_id}").update({
        "trial_status": "active",
        "trial_started_at": started_at,
        "trial_ends_at": ends_at,
        "trial_started_by": current_user.get("email"),
        "trial_ended_at": None,
        "trial_ended_by": None,
        "updated_at": now,
    })
    log_audit_event(
        user_id=current_user["id"],
        action="institution_trial_started",
        resource_id=institution_id,
        metadata={
            "institution_id": institution_id,
            "trial_status": "active",
            "trial_started_at": started_at,
            "trial_ends_at": ends_at,
            "duration_days": int(duration_days or 14),
        },
    )
    updated = _institution_by_id(institution_id)
    return {"message": "Institution trial started successfully.", "institution": _decorate_institution(institution_id, updated)}


@router.post("/institutions/{institution_id}/trial/end")
def end_institution_trial(
    institution_id: str,
    current_user: dict = Depends(require_root_superadmin),
):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")

    now = utcnow_iso()
    db.reference(f"/institutions/{institution_id}").update({
        "trial_status": "ended",
        "trial_ended_at": now,
        "trial_ended_by": current_user.get("email"),
        "updated_at": now,
    })
    log_audit_event(
        user_id=current_user["id"],
        action="institution_trial_ended",
        resource_id=institution_id,
        metadata={
            "institution_id": institution_id,
            "trial_status": "ended",
            "trial_ended_at": now,
        },
    )
    updated = _institution_by_id(institution_id)
    return {"message": "Institution trial ended successfully.", "institution": _decorate_institution(institution_id, updated)}


@router.patch("/institutions/{institution_id}")
def update_institution(institution_id: str, data: InstitutionUpdateRequest, current_user: dict = Depends(require_root_superadmin)):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")

    updates = {}
    if data.name is not None:
        name = data.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Institution name cannot be empty.")
        updates["name"] = name
    if data.code is not None:
        code = data.code.strip().upper()
        if not code:
            raise HTTPException(status_code=400, detail="Institution code cannot be empty.")
        if _institution_by_code(code, exclude_id=institution_id):
            raise HTTPException(status_code=400, detail="Institution code already exists.")
        updates["code"] = code
    for field in ["email", "phone", "website", "address"]:
        value = getattr(data, field)
        if value is not None:
            updates[field] = value.strip() or None
    if data.status is not None:
        updates["status"] = _normalize_status(data.status)
    if data.teacher_limit is not None:
        updates["teacher_limit"] = _teacher_limit(data.teacher_limit)
    updates["updated_at"] = utcnow_iso()
    db.reference(f"/institutions/{institution_id}").update(updates)
    updated = _institution_by_id(institution_id)
    log_audit_event(user_id=current_user["id"], action="institution_updated", resource_id=institution_id, metadata=updates)
    return _decorate_institution(institution_id, updated)


@router.delete("/institutions/{institution_id}")
def delete_institution(institution_id: str, current_user: dict = Depends(require_root_superadmin)):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")
    updates = {"status": "archived", "deleted_at": utcnow_iso(), "updated_at": utcnow_iso()}
    db.reference(f"/institutions/{institution_id}").update(updates)
    log_audit_event(user_id=current_user["id"], action="institution_deleted", resource_id=institution_id, metadata=updates)
    return {"message": "Institution archived successfully.", "id": institution_id}


@router.post("/institutions/{institution_id}/assign-head")
def assign_institution_head(
    institution_id: str,
    data: AssignInstitutionHeadRequest,
    current_user: dict = Depends(require_root_superadmin),
):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")
    if institution.get("head_user_id"):
        raise HTTPException(status_code=400, detail="Institution already has a head. Use replace head instead.")

    mode = (data.mode or "").strip().lower()
    if mode not in {"new", "existing"}:
        raise HTTPException(status_code=400, detail="Mode must be either 'new' or 'existing'.")

    institution_with_id = {"id": institution_id, **institution}
    if mode == "new":
        if not data.new_head:
            raise HTTPException(status_code=400, detail="New head details are required.")
        head_setup = _create_institution_head_account(
            (data.new_head.name or "").strip(),
            (data.new_head.email or "").strip().lower(),
            institution_with_id,
            current_user,
        )
    else:
        existing_user_id = (data.existing_user_id or "").strip()
        if not existing_user_id:
            raise HTTPException(status_code=400, detail="Existing user id is required.")
        target_user = _user_by_id(existing_user_id)
        if not target_user:
            raise HTTPException(status_code=404, detail="Selected head user was not found.")
        head_setup = {"user": _assign_user_as_institution_head(target_user, institution_with_id, current_user)}

    updated_institution = _institution_by_id(institution_id)
    log_audit_event(
        user_id=current_user["id"],
        action="institution_head_assigned",
        resource_id=institution_id,
        metadata={"institution_id": institution_id, "mode": mode},
    )
    return {
        "institution": _decorate_institution(institution_id, updated_institution),
        "head_setup": head_setup,
    }


@router.post("/institutions/{institution_id}/replace-head")
def replace_institution_head(
    institution_id: str,
    data: ReplaceInstitutionHeadRequest,
    current_user: dict = Depends(require_root_superadmin),
):
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")
    current_head_id = institution.get("head_user_id")
    if not current_head_id:
        raise HTTPException(status_code=400, detail="Institution does not currently have a head assigned.")
    current_head = _user_by_id(current_head_id)
    if not current_head:
        raise HTTPException(status_code=404, detail="Current institution head not found.")

    old_head_new_role = normalize_role(data.old_head_new_role)
    if old_head_new_role not in {ROLE_TEACHER, ROLE_STUDENT}:
        raise HTTPException(status_code=400, detail="Old head new role must be teacher or student.")

    mode = (data.mode or "").strip().lower()
    if mode not in {"new", "existing"}:
        raise HTTPException(status_code=400, detail="Mode must be either 'new' or 'existing'.")

    institution_with_id = {"id": institution_id, **institution}
    new_head = None
    head_setup = None
    if mode == "new":
        if not data.new_head:
            raise HTTPException(status_code=400, detail="New head details are required.")
        head_setup = _create_institution_head_account(
            (data.new_head.name or "").strip(),
            (data.new_head.email or "").strip().lower(),
            institution_with_id,
            current_user,
        )
        new_head = head_setup["user"]
    else:
        existing_user_id = (data.existing_user_id or "").strip()
        if not existing_user_id:
            raise HTTPException(status_code=400, detail="Existing user id is required.")
        target_user = _user_by_id(existing_user_id)
        if not target_user:
            raise HTTPException(status_code=404, detail="Selected replacement user not found.")
        if target_user["id"] == current_head_id:
            raise HTTPException(status_code=400, detail="Replacement head must be different from the current head.")
        new_head = _assign_user_as_institution_head(target_user, institution_with_id, current_user)
        head_setup = {"user": new_head}

    downgrade_updates = {
        "role": old_head_new_role,
        "updated_at": utcnow_iso(),
    }
    if old_head_new_role == ROLE_STUDENT:
        downgrade_updates["institution_id"] = institution_id
        downgrade_updates["institution_name"] = institution.get("name")
    db.reference(f"/users/{current_head_id}").update(downgrade_updates)

    log_audit_event(
        user_id=current_user["id"],
        action="institution_head_replaced",
        resource_id=institution_id,
        metadata={
            "institution_id": institution_id,
            "old_head_user_id": current_head_id,
            "new_head_user_id": new_head["id"],
            "old_head_new_role": old_head_new_role,
        },
    )

    updated_institution = _institution_by_id(institution_id)
    return {
        "institution": _decorate_institution(institution_id, updated_institution),
        "old_head": {
            "id": current_head_id,
            "name": current_head.get("name"),
            "email": current_head.get("email"),
            "new_role": old_head_new_role,
        },
        "new_head": head_setup,
    }


@router.get("/institution-head/overview")
def get_institution_head_overview(current_user: dict = Depends(require_institution_head)):
    institution_id = current_user["institution_id"]
    institution = _institution_by_id(institution_id)
    if not institution or institution.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Institution not found.")

    teachers = _institution_teacher_rows(institution_id)
    tests = [
        {"id": test_id, **test}
        for test_id, test in (db.reference("/tests").get() or {}).items()
        if test.get("institution_id") == institution_id
    ]
    test_ids = {row["id"] for row in tests}
    submissions = [sub for sub in (db.reference("/submissions").get() or {}).values() if sub.get("test_id") in test_ids]

    return {
        "institution": _decorate_institution(institution_id, institution),
        "trial": _normalized_trial_payload(institution),
        "snapshot": {
            "teachers": len(teachers),
            "teacher_limit": int(institution.get("teacher_limit") or 0),
            "assessments": len(tests),
            "submissions": len(submissions),
        },
        "teachers": [
            {
                "id": teacher["id"],
                "name": teacher.get("name"),
                "email": teacher.get("email"),
                "created_at": teacher.get("created_at"),
                "updated_at": teacher.get("updated_at"),
            }
            for teacher in sorted(teachers, key=lambda item: item.get("created_at") or "", reverse=True)
        ],
    }


@router.get("/institution-head/teachers")
def list_institution_teachers(current_user: dict = Depends(require_institution_head)):
    teachers = _institution_teacher_rows(current_user["institution_id"])
    teachers.sort(key=lambda item: item.get("created_at") or "", reverse=True)
    return teachers


@router.post("/institution-head/teachers")
def create_institution_teacher(
    data: InstitutionTeacherCreateRequest,
    current_user: dict = Depends(require_institution_head),
):
    institution, _teacher_count, _teacher_limit = _assert_institution_head_capacity(current_user["institution_id"])
    name = (data.name or "").strip()
    email = (data.email or "").strip().lower()
    if not name:
        raise HTTPException(status_code=400, detail="Teacher name is required.")
    if not email:
        raise HTTPException(status_code=400, detail="Teacher email is required.")
    return _create_teacher_account(name, email, {"id": current_user["institution_id"], **institution}, current_user)


@router.patch("/institution-head/teachers/{teacher_id}")
def update_institution_teacher(
    teacher_id: str,
    data: InstitutionTeacherUpdateRequest,
    current_user: dict = Depends(require_institution_head),
):
    teacher = _user_by_id(teacher_id)
    if not teacher or teacher.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Teacher not found.")
    if teacher.get("institution_id") != current_user["institution_id"] or normalize_role(teacher.get("role")) != ROLE_TEACHER:
        raise HTTPException(status_code=403, detail="Teacher does not belong to your institution.")

    updates = {"updated_at": utcnow_iso()}
    if data.name is not None:
        name = data.name.strip()
        if not name:
            raise HTTPException(status_code=400, detail="Teacher name cannot be empty.")
        updates["name"] = name
    if data.email is not None:
        email = data.email.strip().lower()
        if not email:
            raise HTTPException(status_code=400, detail="Teacher email cannot be empty.")
        existing = get_user_by_email(email)
        if existing and existing.get("id") != teacher_id:
            raise HTTPException(status_code=400, detail="A user with this email already exists.")
        updates["email"] = email

    db.reference(f"/users/{teacher_id}").update(updates)
    log_audit_event(
        user_id=current_user["id"],
        action="teacher_updated",
        resource_id=teacher_id,
        metadata={"institution_id": current_user["institution_id"], "updated_fields": sorted(updates.keys())},
    )
    return _user_by_id(teacher_id)


@router.delete("/institution-head/teachers/{teacher_id}")
def delete_institution_teacher(teacher_id: str, current_user: dict = Depends(require_institution_head)):
    teacher = _user_by_id(teacher_id)
    if not teacher or teacher.get("deleted_at"):
        raise HTTPException(status_code=404, detail="Teacher not found.")
    if teacher.get("institution_id") != current_user["institution_id"] or normalize_role(teacher.get("role")) != ROLE_TEACHER:
        raise HTTPException(status_code=403, detail="Teacher does not belong to your institution.")

    updates = {
        "deleted_at": utcnow_iso(),
        "updated_at": utcnow_iso(),
        "status": "archived",
    }
    db.reference(f"/users/{teacher_id}").update(updates)
    log_audit_event(
        user_id=current_user["id"],
        action="teacher_archived",
        resource_id=teacher_id,
        metadata={"institution_id": current_user["institution_id"]},
    )
    return {"message": "Teacher archived successfully.", "teacher_id": teacher_id}


@router.get("/institution-head/assessment-monitoring")
def get_institution_head_monitoring(current_user: dict = Depends(require_institution_head)):
    scoped = get_assessment_monitoring(current_user)
    institution_id = current_user["institution_id"]
    filtered = {}
    for key, rows in scoped.items():
        filtered[key] = [row for row in rows if row.get("institution_id") == institution_id or row.get("institution") == current_user.get("institution_name")]
    return filtered


@router.get("/audit-logs")
def get_audit_logs(
    page: int = 1,
    limit: int = 20,
    q: str | None = None,
    user_id: str | None = None,
    action: str | None = None,
    status: str | None = None,
    from_date: str | None = None,
    to_date: str | None = None,
    current_user: dict = Depends(require_superadmin),
):
    logs_ref = db.reference("/audit_logs").get() or {}
    logs = []
    for log_id, log in logs_ref.items():
        row = {"id": log_id, **(log if isinstance(log, dict) else {"value": log})}
        metadata = row.get("metadata")
        metadata_dict = metadata if isinstance(metadata, dict) else {}
        timestamp = _parse_iso(row.get("timestamp"))
        if from_date and timestamp:
            start = _parse_iso(from_date)
            if start and timestamp < start:
                continue
        if to_date and timestamp:
            end = _parse_iso(to_date)
            if end and timestamp > end:
                continue
        if user_id and str(row.get("user_id")) != user_id:
            continue
        if action and str(row.get("action")) != action:
            continue
        if q:
            haystack = " ".join([str(row.get("action") or ""), str(row.get("resource_id") or ""), str(row.get("metadata") or "")]).lower()
            if q.lower() not in haystack:
                continue
        if status and str(metadata_dict.get("status") or "").lower() != status.lower():
            continue
        row["metadata"] = metadata_dict
        logs.append(row)
    logs.sort(key=lambda x: x.get("timestamp") or "", reverse=True)
    total = len(logs)
    start = max(0, (page - 1) * limit)
    end = start + limit
    return {"items": logs[start:end], "page": page, "limit": limit, "total": total}
