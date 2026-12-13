"""Rebecca panel adapter implementing the PasarGuardClient contract.

Translates PGClockBot's PasarGuard-shaped calls (by-id user routes, groups,
user templates, admin roles, single-host endpoints, node stats) to Rebecca's
REST API (username-keyed users, Services v2, built-in admin roles/permissions,
bulk hosts, and node usage endpoints).
"""

from __future__ import annotations

import logging
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

from app.services.pasarguard import (
    ADMIN_DIRECTORY_MAX_PAGES,
    ADMIN_DIRECTORY_PAGE_SIZE,
    AdminDirectoryIncomplete,
    PasarGuardClient,
    PasarGuardError,
    _is_admin_named,
    as_any_list,
    as_list,
    is_pg_not_found,
)

logger = logging.getLogger(__name__)

_USER_ID_CACHE_MAX = 4096
_USER_SCAN_PAGE_SIZE = 200
_USER_SCAN_MAX_PAGES = 50

REBECCA_ROLE_ID_TO_NAME: dict[int, str] = {
    1: "full_access",
    2: "sudo",
    3: "reseller",
    4: "standard",
}

REBECCA_ROLE_NAME_TO_ID: dict[str, int] = {
    name: role_id for role_id, name in REBECCA_ROLE_ID_TO_NAME.items()
}

_SYNTHETIC_ROLES: list[dict[str, Any]] = [
    {
        "id": 1,
        "name": "full_access",
        "is_sudo": True,
        "permissions": {"*": True},
        "limits": {},
    },
    {
        "id": 2,
        "name": "sudo",
        "is_sudo": True,
        "permissions": {"*": True},
        "limits": {},
    },
    {
        "id": 3,
        "name": "reseller",
        "is_sudo": False,
        "permissions": {"users.create": True, "users.read": True, "users.update": True},
        "limits": {},
    },
    {
        "id": 4,
        "name": "standard",
        "is_sudo": False,
        "permissions": {"users.create": True, "users.read": True, "users.update": True},
        "limits": {},
    },
]


def _encode_path_segment(value: str) -> str:
    return quote((value or "").strip(), safe="")


def _normalize_rebecca_user(
    user: dict[str, Any],
    *,
    fallback_id: int | None = None,
) -> dict[str, Any]:
    """Ensure PasarGuard-expected keys (`id`, `group_ids`) exist on a Rebecca user."""
    out = dict(user)
    if out.get("id") is None and fallback_id is not None:
        out["id"] = int(fallback_id)
    if "group_ids" not in out:
        service_id = out.get("service_id")
        out["group_ids"] = [int(service_id)] if service_id is not None else []
    if "admin" not in out and out.get("admin_username"):
        out["admin"] = out["admin_username"]
    return out


def _normalize_rebecca_service_as_group(service: dict[str, Any]) -> dict[str, Any]:
    """Map a Rebecca Service v2 record into a PasarGuard group-shaped dict."""
    out = dict(service)
    out.setdefault("is_disabled", False)
    out.setdefault("inbound_tags", [])
    return out


def _normalize_rebecca_admin(admin: dict[str, Any]) -> dict[str, Any]:
    """Map Rebecca admin fields onto PasarGuard-expected keys."""
    out = dict(admin)
    role_val = out.get("role")
    if isinstance(role_val, str):
        role_id = REBECCA_ROLE_NAME_TO_ID.get(role_val.strip().lower())
        if role_id is not None and out.get("role_id") is None:
            out["role_id"] = role_id
        if "is_sudo" not in out:
            out["is_sudo"] = role_val.strip().lower() in {"sudo", "full_access"}
    if "is_disabled" not in out:
        status = str(out.get("status") or "").strip().lower()
        out["is_disabled"] = status in {"disabled", "deleted"}
    return out


def _normalize_expire_ts(value: Any) -> int | None:
    """Convert PasarGuard expire (int or ISO-8601 string) to integer Unix timestamp."""
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        ts = int(value)
        return ts if ts > 0 else 0
    if isinstance(value, str):
        raw = value.strip()
        if not raw:
            return None
        if raw.isdigit():
            ts = int(raw)
            return ts if ts > 0 else 0
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return int(dt.timestamp())
        except ValueError:
            return None
    return None


def _translate_user_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate a PasarGuard user create/modify payload into Rebecca's schema."""
    out = dict(payload)
    group_ids = out.pop("group_ids", None)
    if out.get("service_id") is None and isinstance(group_ids, list) and group_ids:
        try:
            out["service_id"] = int(group_ids[0])
        except (TypeError, ValueError):
            logger.debug("_translate_user_payload: ignoring non-int group_id %r", group_ids[0])
    if "expire" in out:
        ts = _normalize_expire_ts(out["expire"])
        if ts is None:
            out.pop("expire", None)
        else:
            out["expire"] = ts
    # Drop PasarGuard-only keys that Rebecca rejects or ignores.
    out.pop("template_id", None)
    out.pop("user_template_id", None)
    out.pop("proxy_settings", None)
    out.pop("hwid_limit", None)
    if "disabled" in out and "status" not in out:
        disabled = bool(out.pop("disabled"))
        out["status"] = "disabled" if disabled else "active"
    return out


def _translate_admin_create_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate a PasarGuard admin creation payload to Rebecca's POST /api/admin."""
    out = dict(payload)
    role_val = out.get("role")
    if not isinstance(role_val, str) or not role_val.strip():
        role_id = out.pop("role_id", None)
        if role_id is not None:
            try:
                out["role"] = REBECCA_ROLE_ID_TO_NAME.get(int(role_id), "reseller")
            except (TypeError, ValueError):
                out["role"] = "reseller"
        elif out.pop("is_sudo", False):
            out["role"] = "sudo"
        else:
            out["role"] = "reseller"
    else:
        out.pop("role_id", None)
        out.pop("is_sudo", None)
    return out


def _translate_admin_modify_payload(payload: dict[str, Any]) -> tuple[dict[str, Any], bool | None]:
    """Translate a PasarGuard admin update payload; return `(body, disable_toggle)`."""
    out = dict(payload)
    disable_toggle: bool | None = None
    if "is_disabled" in out:
        disable_toggle = bool(out.pop("is_disabled"))
    elif "disabled" in out:
        disable_toggle = bool(out.pop("disabled"))
    if "role_id" in out and "role" not in out:
        role_id = out.pop("role_id")
        if role_id is not None:
            try:
                out["role"] = REBECCA_ROLE_ID_TO_NAME.get(int(role_id), "reseller")
            except (TypeError, ValueError):
                logger.debug("_translate_admin_modify_payload: invalid role_id %r", role_id)
    out.pop("is_sudo", None)
    return out, disable_toggle


def _translate_service_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Translate a PasarGuard group payload to Rebecca's Service v2 payload."""
    out: dict[str, Any] = {
        "name": str(payload.get("name") or "").strip(),
    }
    if "description" in payload:
        out["description"] = payload.get("description")
    if "hosts" in payload and isinstance(payload["hosts"], list):
        out["hosts"] = payload["hosts"]
    if "admin_ids" in payload and isinstance(payload["admin_ids"], list):
        out["admin_ids"] = payload["admin_ids"]
    if "usage_coefficient" in payload:
        out["usage_coefficient"] = payload["usage_coefficient"]
    return out


class RebeccaClient(PasarGuardClient):
    """Drop-in PasarGuardClient adapter backed by Rebecca's HTTP API."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._user_id_to_username: dict[int, str] = {}

    async def _headers(self) -> dict[str, str]:
        # Rebecca authenticates API keys (`rk_...`) via Authorization: Bearer.
        if self._api_key:
            await self._ensure_api_base()
            return {"Authorization": f"Bearer {self._api_key}"}
        return await super()._headers()

    def _remember_user(self, user: Any) -> None:
        if not isinstance(user, dict):
            return
        uid = user.get("id")
        uname = str(user.get("username") or "").strip()
        if uid is None or not uname:
            return
        try:
            uid_int = int(uid)
        except (TypeError, ValueError):
            return
        if len(self._user_id_to_username) >= _USER_ID_CACHE_MAX:
            self._user_id_to_username.clear()
        self._user_id_to_username[uid_int] = uname

    def _forget_user_id(self, user_id: int) -> None:
        self._user_id_to_username.pop(int(user_id), None)

    async def _resolve_username(self, user_id: int) -> str:
        uid = int(user_id)
        cached = self._user_id_to_username.get(uid)
        if cached:
            return cached
        for page in range(_USER_SCAN_MAX_PAGES):
            data = await self.request(
                "GET",
                "/api/users",
                params={"offset": page * _USER_SCAN_PAGE_SIZE, "limit": _USER_SCAN_PAGE_SIZE},
                use_cache=False,
            )
            users = as_list(data, "users", "items")
            for item in users:
                self._remember_user(item)
            if uid in self._user_id_to_username:
                return self._user_id_to_username[uid]
            if len(users) < _USER_SCAN_PAGE_SIZE:
                break
        raise PasarGuardError(f"کاربر با شناسه {uid} در پنل ربکا یافت نشد", 404)

    # ---- Users -------------------------------------------------------------

    async def get_users(
        self,
        *,
        cache_max_age: float | None = None,
        last_good_ok: bool = False,
        **params: Any,
    ) -> dict:
        data = await self._display_read(
            "/api/users",
            params=params,
            cache_max_age=cache_max_age,
            last_good_ok=last_good_ok,
        )
        if isinstance(data, dict) and isinstance(data.get("users"), list):
            normalized = []
            for item in data["users"]:
                if isinstance(item, dict):
                    self._remember_user(item)
                    normalized.append(_normalize_rebecca_user(item))
                else:
                    normalized.append(item)
            out = dict(data)
            out["users"] = normalized
            return out
        return data

    async def list_users_by_ids(self, ids: list[int]) -> Any:
        wanted = {int(i) for i in ids}
        if not wanted:
            return {"users": [], "total": 0}
        matched: list[dict[str, Any]] = []
        for page in range(_USER_SCAN_MAX_PAGES):
            data = await self.request(
                "GET",
                "/api/users",
                params={"offset": page * _USER_SCAN_PAGE_SIZE, "limit": _USER_SCAN_PAGE_SIZE},
                use_cache=False,
            )
            users = as_list(data, "users", "items")
            for item in users:
                self._remember_user(item)
                uid = item.get("id")
                if uid is not None and int(uid) in wanted:
                    matched.append(_normalize_rebecca_user(item))
            if len(matched) >= len(wanted) or len(users) < _USER_SCAN_PAGE_SIZE:
                break
        return {"users": matched, "total": len(matched)}

    async def get_user_by_username(self, username: str) -> dict:
        enc = _encode_path_segment(username)
        data = await self.request("GET", f"/api/user/{enc}")
        if not isinstance(data, dict):
            return {}
        self._remember_user(data)
        return _normalize_rebecca_user(data)

    async def get_user_by_id(self, user_id: int, *, use_cache: bool = True) -> dict:
        uname = await self._resolve_username(user_id)
        enc = _encode_path_segment(uname)
        data = await self.request("GET", f"/api/user/{enc}", use_cache=use_cache)
        if not isinstance(data, dict):
            return {}
        normalized = _normalize_rebecca_user(data, fallback_id=int(user_id))
        self._remember_user(normalized)
        return normalized

    async def create_user(self, payload: dict) -> dict:
        body = _translate_user_payload(payload)
        if body.get("service_id") is not None:
            path = "/api/v2/users"
        else:
            path = "/api/user"
            if not body.get("proxies"):
                body["proxies"] = {"vless": {}}
        data = await self.request("POST", path, json=body)
        if not isinstance(data, dict):
            return {}
        self._remember_user(data)
        return _normalize_rebecca_user(data)

    async def create_user_from_template(self, payload: dict) -> dict:
        """Rebecca has no panel-side user templates; create the user directly."""
        return await self.create_user(payload)

    async def modify_user_by_id(self, user_id: int, payload: dict) -> dict:
        uname = await self._resolve_username(user_id)
        enc = _encode_path_segment(uname)
        body = _translate_user_payload(payload)
        data = await self.request("PUT", f"/api/user/{enc}", json=body)
        if not isinstance(data, dict):
            return {}
        normalized = _normalize_rebecca_user(data, fallback_id=int(user_id))
        self._remember_user(normalized)
        return normalized

    async def modify_user_with_template(self, user_id: int, payload: dict) -> dict:
        """Rebecca has no panel-side user templates; modify the user directly."""
        return await self.modify_user_by_id(user_id, payload)

    async def delete_user_by_id(self, user_id: int) -> None:
        uname = await self._resolve_username(user_id)
        enc = _encode_path_segment(uname)
        await self.request("DELETE", f"/api/user/{enc}")
        self._forget_user_id(user_id)

    async def reset_user_by_id(self, user_id: int) -> dict:
        uname = await self._resolve_username(user_id)
        enc = _encode_path_segment(uname)
        data = await self.request("POST", f"/api/user/{enc}/reset")
        if isinstance(data, dict):
            return _normalize_rebecca_user(data, fallback_id=int(user_id))
        return {}

    async def revoke_sub_by_id(self, user_id: int) -> dict:
        uname = await self._resolve_username(user_id)
        enc = _encode_path_segment(uname)
        data = await self.request("POST", f"/api/user/{enc}/revoke_sub")
        if isinstance(data, dict):
            return _normalize_rebecca_user(data, fallback_id=int(user_id))
        return {}

    async def set_disabled_by_id(self, user_id: int, disabled: bool) -> dict:
        return await self.modify_user_by_id(
            user_id,
            {"status": "disabled" if disabled else "active"},
        )

    async def set_owner_by_id(self, user_id: int, admin_username: str) -> dict:
        return await self.modify_user_by_id(
            user_id,
            {"admin_username": str(admin_username or "").strip()},
        )

    async def get_user_usage(self, user_id: int) -> Any:
        uname = await self._resolve_username(user_id)
        enc = _encode_path_segment(uname)
        return await self.request("GET", f"/api/user/{enc}/usage")

    # ---- User Templates (not native in Rebecca) ----------------------------

    async def get_user_templates(self) -> Any:
        return {"templates": [], "total": 0}

    async def get_user_templates_simple(self) -> list[dict]:
        return []

    async def get_user_template(self, template_id: int) -> dict:
        raise PasarGuardError(
            "ربکا از تمپلیت سمت پنل پشتیبانی نمی‌کند؛ پلن‌ها مستقیماً با مشخصات خودشان ساخته می‌شوند.",
            404,
        )

    async def create_user_template(self, payload: dict) -> dict:
        raise PasarGuardError(
            "ساخت تمپلیت سمت پنل در ربکا پشتیبانی نمی‌شود؛ تنظیمات پلن را در بخش پلن‌ها انجام دهید.",
            501,
        )

    async def modify_user_template(self, template_id: int, payload: dict) -> dict:
        raise PasarGuardError(
            "ویرایش تمپلیت سمت پنل در ربکا پشتیبانی نمی‌شود؛ تنظیمات پلن را در بخش پلن‌ها انجام دهید.",
            501,
        )

    async def delete_user_template(self, template_id: int) -> None:
        raise PasarGuardError(
            "حذف تمپلیت سمت پنل در ربکا پشتیبانی نمی‌شود.",
            501,
        )

    # ---- Groups <-> Services v2 --------------------------------------------

    async def get_groups(self) -> Any:
        data = await self.request("GET", "/api/v2/services")
        services = as_list(data, "services", "items")
        return {"groups": [_normalize_rebecca_service_as_group(s) for s in services], "total": len(services)}

    async def get_groups_simple(
        self,
        *,
        cache_max_age: float | None = None,
        last_good_ok: bool = False,
    ) -> list[dict]:
        data = await self._display_read(
            "/api/v2/services",
            cache_max_age=cache_max_age,
            last_good_ok=last_good_ok,
        )
        services = as_list(data, "services", "items")
        return [_normalize_rebecca_service_as_group(s) for s in services]

    async def create_group(self, payload: dict) -> dict:
        data = await self.request("POST", "/api/v2/services", json=_translate_service_payload(payload))
        return _normalize_rebecca_service_as_group(data) if isinstance(data, dict) else {}

    async def get_group(self, group_id: int) -> dict:
        data = await self.request("GET", f"/api/v2/services/{int(group_id)}")
        return _normalize_rebecca_service_as_group(data) if isinstance(data, dict) else {}

    async def modify_group(self, group_id: int, payload: dict) -> dict:
        data = await self.request(
            "PUT",
            f"/api/v2/services/{int(group_id)}",
            json=_translate_service_payload(payload),
        )
        return _normalize_rebecca_service_as_group(data) if isinstance(data, dict) else {}

    async def delete_group(self, group_id: int) -> None:
        await self.request("DELETE", f"/api/v2/services/{int(group_id)}")

    async def set_group_disabled(self, group_id: int, disabled: bool) -> Any:
        raise PasarGuardError(
            "غیرفعال‌سازی گروه/سرویس در ربکا پشتیبانی نمی‌شود.",
            501,
        )

    # ---- Inbounds & Hosts --------------------------------------------------

    async def get_inbounds(self) -> list:
        data = await self.request("GET", "/api/inbounds")
        return as_any_list(data, "inbounds")

    async def get_hosts(
        self,
        *,
        cache_max_age: float | None = None,
        last_good_ok: bool = False,
    ) -> list[dict]:
        data = await self._display_read(
            "/api/hosts",
            cache_max_age=cache_max_age,
            last_good_ok=last_good_ok,
        )
        return as_list(data, "hosts")

    async def get_host(self, host_id: int) -> dict:
        target = int(host_id)
        for host in await self.get_hosts():
            if host.get("id") is not None and int(host["id"]) == target:
                return host
        raise PasarGuardError(f"هاست با شناسه {target} یافت نشد", 404)

    async def create_host(self, payload: dict) -> dict:
        hosts = await self.get_hosts()
        new_host = dict(payload)
        hosts.append(new_host)
        updated = await self.request("PUT", "/api/hosts", json=hosts)
        if isinstance(updated, list) and updated:
            last = updated[-1]
            return last if isinstance(last, dict) else new_host
        return new_host

    async def modify_host(self, host_id: int, payload: dict) -> dict:
        target = int(host_id)
        hosts = await self.get_hosts()
        replaced = False
        new_hosts: list[dict[str, Any]] = []
        merged_target: dict[str, Any] = {}
        for host in hosts:
            if host.get("id") is not None and int(host["id"]) == target:
                merged_target = {**host, **payload, "id": target}
                new_hosts.append(merged_target)
                replaced = True
            else:
                new_hosts.append(host)
        if not replaced:
            raise PasarGuardError(f"هاست با شناسه {target} یافت نشد", 404)
        await self.request("PUT", "/api/hosts", json=new_hosts)
        return merged_target

    async def delete_host(self, host_id: int) -> None:
        target = int(host_id)
        hosts = await self.get_hosts()
        remaining = [h for h in hosts if h.get("id") is None or int(h["id"]) != target]
        if len(remaining) == len(hosts):
            raise PasarGuardError(f"هاست با شناسه {target} یافت نشد", 404)
        await self.request("PUT", "/api/hosts", json=remaining)

    async def set_host_disabled(self, host_id: int, disabled: bool) -> Any:
        return await self.request(
            "PUT",
            f"/api/hosts/{int(host_id)}/status",
            json={"is_disabled": bool(disabled)},
        )

    # ---- Admins & Roles ----------------------------------------------------

    async def get_admins(self) -> list[dict]:
        data = await self.request("GET", "/api/admins")
        return [_normalize_rebecca_admin(a) for a in as_list(data, "admins")]

    async def get_admins_simple(
        self,
        *,
        cache_max_age: float | None = None,
        last_good_ok: bool = False,
    ) -> list[dict]:
        data = await self._display_read(
            "/api/admins",
            cache_max_age=cache_max_age,
            last_good_ok=last_good_ok,
        )
        return [_normalize_rebecca_admin(a) for a in as_list(data, "admins")]

    async def get_current_admin(self, *, last_good_ok: bool = False) -> dict | None:
        current = await super().get_current_admin(last_good_ok=last_good_ok)
        return _normalize_rebecca_admin(current) if current else None

    async def get_admin_gate(self, username: str) -> tuple[str, dict | None]:
        uname = (username or "").strip()
        if not uname:
            return "missing", None
        saw_unreachable = False
        try:
            current = await self.get_current_admin()
            if _is_admin_named(current, uname):
                return "ok", current
        except Exception as exc:
            if getattr(exc, "status_code", None) not in (403, 404, 405):
                saw_unreachable = True

        enc = _encode_path_segment(uname)
        try:
            data = await self.request("GET", f"/api/admin/{enc}")
            if _is_admin_named(data, uname):
                return "ok", _normalize_rebecca_admin(data)
        except Exception as exc:
            saw_unreachable = saw_unreachable or not is_pg_not_found(exc)

        try:
            found = await self._find_rebecca_admin_in_directory(uname)
        except Exception as exc:
            saw_unreachable = saw_unreachable or not is_pg_not_found(exc)
            found = None
        if found is not None:
            return "ok", _normalize_rebecca_admin(found)
        return ("unreachable" if saw_unreachable else "missing"), None

    async def _find_rebecca_admin_in_directory(self, username: str) -> dict | None:
        seen: set[str] = set()
        for page in range(ADMIN_DIRECTORY_MAX_PAGES):
            params = {
                "offset": page * ADMIN_DIRECTORY_PAGE_SIZE,
                "limit": ADMIN_DIRECTORY_PAGE_SIZE,
            }
            admins = as_list(await self.request("GET", "/api/admins", params=params), "admins")
            match = next((a for a in admins if _is_admin_named(a, username)), None)
            if match is not None:
                return match
            if len(admins) < ADMIN_DIRECTORY_PAGE_SIZE:
                return None
            names = {str(a.get("username") or "").strip().lower() for a in admins}
            if len(admins) > ADMIN_DIRECTORY_PAGE_SIZE or names <= seen:
                raise AdminDirectoryIncomplete(username)
            seen |= names
        raise AdminDirectoryIncomplete(username)

    async def get_admin_roles(self) -> list[dict]:
        return [dict(role) for role in _SYNTHETIC_ROLES]

    async def get_admin_roles_with_limits(self) -> list[dict]:
        return [dict(role) for role in _SYNTHETIC_ROLES]

    async def get_admin_role(self, role_id: int) -> dict:
        rid = int(role_id)
        for role in _SYNTHETIC_ROLES:
            if role["id"] == rid:
                return dict(role)
        return {}

    async def create_admin(self, payload: dict) -> dict:
        body = _translate_admin_create_payload(payload)
        data = await self.request("POST", "/api/admin", json=body)
        return _normalize_rebecca_admin(data) if isinstance(data, dict) else {}

    async def modify_admin(self, username: str, payload: dict) -> dict:
        uname = (username or "").strip()
        if not uname:
            raise PasarGuardError("نام ادمین نامعتبر است.", 400)
        enc = _encode_path_segment(uname)
        body, disable_toggle = _translate_admin_modify_payload(payload)
        result: dict[str, Any] = {}
        if body:
            data = await self.request("PUT", f"/api/admin/{enc}", json=body)
            if isinstance(data, dict):
                result = _normalize_rebecca_admin(data)
        if disable_toggle is not None:
            action = "disable" if disable_toggle else "enable"
            toggled = await self.request("POST", f"/api/admin/{enc}/{action}")
            if isinstance(toggled, dict):
                result = _normalize_rebecca_admin(toggled)
        return result

    async def reset_admin_usage(self, username: str) -> dict:
        uname = (username or "").strip()
        if not uname:
            raise PasarGuardError("نام ادمین نامعتبر است", 400)
        enc = _encode_path_segment(uname)
        data = await self.request("POST", f"/api/admin/usage/reset/{enc}")
        return _normalize_rebecca_admin(data) if isinstance(data, dict) else {}

    async def delete_admin(self, username: str) -> Any:
        uname = (username or "").strip()
        if not uname:
            raise PasarGuardError("نام ادمین نامعتبر است", 400)
        enc = _encode_path_segment(uname)
        return await self.request("DELETE", f"/api/admin/{enc}")

    # ---- Nodes -------------------------------------------------------------

    async def get_nodes_simple(self, *, cache_max_age: float | None = None) -> list[dict]:
        return await self.get_nodes(cache_max_age=cache_max_age)

    async def get_nodes_realtime(self) -> Any:
        return await self.request("GET", "/api/nodes/usage")

    async def reset_node(self, node_id: int) -> Any:
        return await self.request("POST", f"/api/node/{int(node_id)}/usage/reset")

    async def reconnect_all_nodes(self) -> Any:
        nodes = await self.get_nodes()
        results = []
        for node in nodes:
            nid = node.get("id")
            if nid is not None:
                results.append(await self.reconnect_node(int(nid)))
        return {"reconnected": len(results)}
