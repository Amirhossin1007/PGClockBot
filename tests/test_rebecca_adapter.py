from __future__ import annotations

import json
import unittest
from typing import Any
from unittest.mock import AsyncMock, patch

import httpx

from app.config import get_settings
from app.services.pasarguard import PasarGuardClient, PasarGuardError, build_panel_client
from app.services.rebecca import RebeccaClient


def _make_rebecca_client(handler) -> RebeccaClient:
    client = RebeccaClient(api_key="test-key")
    client.base_url = "https://rebecca.example.com"
    client._client = httpx.AsyncClient(
        base_url="https://rebecca.example.com",
        transport=httpx.MockTransport(handler),
    )
    client._api_base_resolved = True
    return client


class RebeccaAdapterTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._safe_target_patch = patch.object(
            PasarGuardClient,
            "_ensure_safe_target",
            new=AsyncMock(return_value=None),
        )
        self._safe_target_patch.start()
        self.addCleanup(self._safe_target_patch.stop)
    def test_build_panel_client_selects_backend_from_settings(self) -> None:
        settings = get_settings()
        orig = settings.panel_backend
        try:
            settings.panel_backend = "rebecca"
            reb = build_panel_client(api_key="k")
            self.assertIsInstance(reb, RebeccaClient)

            settings.panel_backend = "pasarguard"
            pg = build_panel_client(api_key="k")
            self.assertIs(type(pg), PasarGuardClient)
        finally:
            settings.panel_backend = orig

    async def test_user_crud_by_id_translates_to_username_routes(self) -> None:
        calls: list[tuple[str, str, Any]] = []
        users_store: dict[str, dict[str, Any]] = {
            "ali": {
                "id": 42,
                "username": "ali",
                "status": "active",
                "used_traffic": 1024,
                "data_limit": 10737418240,
                "service_id": 7,
                "admin_username": "reseller1",
                "subscription_url": "/sub/ali-token",
            }
        }

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            calls.append((request.method, request.url.path, body))
            if request.method == "GET" and request.url.path == "/api/users":
                return httpx.Response(200, json={"users": list(users_store.values()), "total": len(users_store)})
            if request.method == "GET" and request.url.path == "/api/user/ali":
                detail = dict(users_store["ali"])
                detail.pop("id", None)  # Rebecca UserDetail omits id in JSON
                return httpx.Response(200, json=detail)
            if request.method == "POST" and request.url.path in ("/api/user", "/api/v2/users"):
                created = {
                    "id": 99,
                    "username": body["username"],
                    "status": body.get("status", "active"),
                    "service_id": body.get("service_id"),
                    "data_limit": body.get("data_limit"),
                    "expire": body.get("expire"),
                }
                users_store[created["username"]] = created
                return httpx.Response(200, json=created)
            if request.method == "PUT" and request.url.path == "/api/user/ali":
                users_store["ali"].update(body or {})
                detail = dict(users_store["ali"])
                detail.pop("id", None)
                return httpx.Response(200, json=detail)
            if request.method == "POST" and request.url.path == "/api/user/ali/reset":
                users_store["ali"]["used_traffic"] = 0
                return httpx.Response(200, json=users_store["ali"])
            if request.method == "POST" and request.url.path == "/api/user/ali/revoke_sub":
                return httpx.Response(200, json=users_store["ali"])
            if request.method == "GET" and request.url.path == "/api/user/ali/usage":
                return httpx.Response(200, json={"used_traffic": 1024})
            if request.method == "DELETE" and request.url.path == "/api/user/ali":
                users_store.pop("ali", None)
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(404, json={"detail": "not found"})

        client = _make_rebecca_client(handler)
        try:
            fetched = await client.get_user_by_id(42, use_cache=False)
            self.assertEqual(fetched["id"], 42)
            self.assertEqual(fetched["username"], "ali")
            self.assertEqual(fetched["group_ids"], [7])

            created = await client.create_user_from_template(
                {
                    "username": "reza",
                    "group_ids": [7],
                    "template_id": 12,
                    "data_limit": 5000,
                    "expire": "2027-01-13T00:00:00Z",
                    "proxy_settings": {},
                }
            )
            self.assertEqual(created["id"], 99)
            self.assertEqual(created["group_ids"], [7])
            post_call = [c for c in calls if c[0] == "POST" and c[1] == "/api/v2/users"][0]
            self.assertEqual(post_call[2]["service_id"], 7)
            self.assertIsInstance(post_call[2]["expire"], int)
            self.assertNotIn("template_id", post_call[2])
            self.assertNotIn("proxy_settings", post_call[2])

            disabled = await client.set_disabled_by_id(42, True)
            self.assertEqual(disabled["status"], "disabled")

            reowned = await client.set_owner_by_id(42, "reseller2")
            self.assertEqual(reowned["admin_username"], "reseller2")

            usage = await client.get_user_usage(42)
            self.assertEqual(usage["used_traffic"], 1024)

            await client.reset_user_by_id(42)
            await client.revoke_sub_by_id(42)
            await client.delete_user_by_id(42)
            self.assertNotIn("ali", users_store)
        finally:
            await client.close()

    async def test_groups_map_to_services_v2_and_templates_are_empty(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.method == "GET" and request.url.path == "/api/v2/services":
                return httpx.Response(
                    200,
                    json=[{"id": 3, "name": "VIP", "usage_coefficient": 1.0, "host_count": 2}],
                )
            if request.method == "POST" and request.url.path == "/api/v2/services":
                body = json.loads(request.content.decode("utf-8"))
                return httpx.Response(200, json={"id": 4, "name": body["name"]})
            return httpx.Response(404, json={"detail": "not found"})

        client = _make_rebecca_client(handler)
        try:
            groups = await client.get_groups_simple()
            self.assertEqual(len(groups), 1)
            self.assertEqual(groups[0]["id"], 3)
            self.assertFalse(groups[0]["is_disabled"])

            created = await client.create_group({"name": "Gold", "usage_coefficient": 1.5})
            self.assertEqual(created["id"], 4)
            self.assertEqual(await client.get_user_templates_simple(), [])
            with self.assertRaises(PasarGuardError):
                await client.create_user_template({"name": "t1"})
        finally:
            await client.close()

    async def test_admin_roles_create_modify_disable_and_reset(self) -> None:
        calls: list[tuple[str, str, Any]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            calls.append((request.method, request.url.path, body))
            if request.method == "POST" and request.url.path == "/api/admin":
                return httpx.Response(
                    200,
                    json={"id": 10, "username": body["username"], "role": body["role"], "status": "active"},
                )
            if request.method == "PUT" and request.url.path == "/api/admin/shop1":
                return httpx.Response(200, json={"id": 10, "username": "shop1", "role": "reseller", "status": "active"})
            if request.method == "POST" and request.url.path == "/api/admin/shop1/disable":
                return httpx.Response(200, json={"id": 10, "username": "shop1", "role": "reseller", "status": "disabled"})
            if request.method == "POST" and request.url.path == "/api/admin/usage/reset/shop1":
                return httpx.Response(200, json={"id": 10, "username": "shop1", "used_traffic": 0})
            return httpx.Response(404, json={"detail": "not found"})

        client = _make_rebecca_client(handler)
        try:
            roles = await client.get_admin_roles()
            self.assertEqual([r["name"] for r in roles], ["full_access", "sudo", "reseller", "standard"])

            created = await client.create_admin({"username": "shop1", "password": "secret", "role_id": 3})
            self.assertEqual(created["role"], "reseller")
            self.assertEqual(created["role_id"], 3)
            self.assertFalse(created["is_disabled"])

            modified = await client.modify_admin("shop1", {"data_limit": 1000, "is_disabled": True})
            self.assertTrue(modified["is_disabled"])

            reset = await client.reset_admin_usage("shop1")
            self.assertEqual(reset["used_traffic"], 0)
        finally:
            await client.close()

    async def test_hosts_and_nodes_translate_to_rebecca_endpoints(self) -> None:
        hosts_state: list[dict[str, Any]] = [{"id": 1, "remark": "H1", "address": "1.1.1.1", "is_disabled": False}]

        def handler(request: httpx.Request) -> httpx.Response:
            nonlocal hosts_state
            body = json.loads(request.content.decode("utf-8")) if request.content else None
            if request.method == "GET" and request.url.path == "/api/hosts":
                return httpx.Response(200, json=hosts_state)
            if request.method == "PUT" and request.url.path == "/api/hosts":
                hosts_state = list(body or [])
                return httpx.Response(200, json=hosts_state)
            if request.method == "PUT" and request.url.path == "/api/hosts/1/status":
                hosts_state[0]["is_disabled"] = bool(body["is_disabled"])
                return httpx.Response(200, json=hosts_state[0])
            if request.method == "GET" and request.url.path == "/api/nodes/usage":
                return httpx.Response(200, json={"usages": []})
            if request.method == "POST" and request.url.path == "/api/node/5/usage/reset":
                return httpx.Response(200, json={"ok": True})
            return httpx.Response(404, json={"detail": "not found"})

        client = _make_rebecca_client(handler)
        try:
            await client.create_host({"id": 2, "remark": "H2", "address": "2.2.2.2"})
            self.assertEqual(len(hosts_state), 2)
            await client.modify_host(2, {"remark": "H2-updated"})
            self.assertEqual(hosts_state[1]["remark"], "H2-updated")
            await client.set_host_disabled(1, True)
            self.assertTrue(hosts_state[0]["is_disabled"])
            await client.delete_host(2)
            self.assertEqual(len(hosts_state), 1)

            realtime = await client.get_nodes_realtime()
            self.assertIn("usages", realtime)
            reset = await client.reset_node(5)
            self.assertTrue(reset["ok"])
        finally:
            await client.close()


if __name__ == "__main__":
    unittest.main()
