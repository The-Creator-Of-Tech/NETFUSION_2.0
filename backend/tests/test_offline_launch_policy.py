"""Offline policy boundary: local in-process synthetic routes, no tool or network dispatch."""
import os
import unittest
from unittest.mock import patch
from fastapi import APIRouter, Depends, FastAPI, HTTPException
from fastapi.testclient import TestClient
from core import access

OWNER="11111111-1111-4111-8111-111111111111"
PROJECT="22222222-2222-4222-8222-222222222222"
TOKEN="fixture-only-local-boundary-test-token-1111"
HEADERS={"Authorization":"Bearer "+TOKEN,"X-NetFusion-User":OWNER,
         "X-NetFusion-Project":PROJECT,"X-NetFusion-Role":"OWNER"}


class OfflinePolicyTests(unittest.TestCase):
    def test_private_scope_and_closed_dispatch(self):
        app=FastAPI(docs_url=None,openapi_url=None,dependencies=[Depends(access.enforce_offline_leaf)])
        access.install_boundary(app)
        called=[]

        @app.get("/telemetry/imports/{archive_id}")
        async def retained(archive_id:str):
            called.append("retained")
            return {"fixture":True}

        @app.post("/review-workflow/rules/evaluate")
        async def review():
            called.append("review")
            return {"fixture":True}

        # Handlers are inert sentinels; no external service, subprocess, driver or
        # active network functionality is invoked by these tests.
        def forbidden():
            called.append("unexpected")
            return {"fixture":False}
        for method,path in [
            ("GET","/capture/interfaces"),("GET","/capture-workbench/interfaces"),
            ("POST","/capture/start"),("POST","/capture-workbench/live/start"),
            ("POST","/scan"),("GET","/ip/info"),("POST","/ai/detective"),
            ("POST","/review-workflow/new-unreviewed-operation"),("POST","/telemetry/imports/{archive_id}"),
        ]: app.add_api_route(path,forbidden,methods=[method])

        with patch.object(access,"LAUNCH_PROFILE","offline"), patch.dict(os.environ,{
            "NETFUSION_OWNER_ID":OWNER,"NETFUSION_PROJECT_ID":PROJECT,"NETFUSION_SERVICE_TOKEN":TOKEN,
            "NETFUSION_ENABLE_LIVE_CAPTURE":"1","NETFUSION_ENABLE_BOUNDED_CAPTURE":"1",
            "NETFUSION_ALLOW_EXTERNAL_AI":"1","NETFUSION_ALLOW_EXTERNAL_LOOKUPS":"1",
            "NETFUSION_LAUNCH_PROFILE":"live","GROQ_API_KEY":"fictional-not-a-key",
        }):
            client=TestClient(app)
            self.assertEqual(client.get("/telemetry/imports/example",headers=HEADERS).status_code,200)
            for method,path in [
                ("GET","/capture/interfaces"),("GET","/capture-workbench/interfaces"),
                ("POST","/capture/start"),("POST","/capture-workbench/live/start"),
                ("POST","/scan"),("GET","/ip/info"),("POST","/ai/detective"),
                ("POST","/review-workflow/new-unreviewed-operation"),
                ("POST","/telemetry/imports/example")]:
                with self.subTest(method=method,path=path):
                    self.assertEqual(client.request(method,path,headers=HEADERS).status_code,403)
            self.assertEqual(client.post("/review-workflow/rules/evaluate",headers=HEADERS,json={}).status_code,200)
            self.assertEqual(client.get("/telemetry/imports/example").status_code,401)
            self.assertEqual(client.get("/telemetry/imports/example",headers={**HEADERS,"X-NetFusion-Project":"33333333-3333-4333-8333-333333333333"}).status_code,403)
            self.assertEqual(client.post("/review-workflow/rules/evaluate",headers={**HEADERS,"X-NetFusion-Role":"VIEWER"},json={}).status_code,403)
            self.assertEqual(called,["retained","review"])
            with self.assertRaises(HTTPException) as raised:
                access.require_live_profile()
            self.assertEqual(raised.exception.status_code,403)

    def test_nested_router_dispatch_checks_the_actual_leaf(self):
        app=FastAPI(docs_url=None,openapi_url=None,dependencies=[Depends(access.enforce_offline_leaf)])
        access.install_boundary(app)
        called=[]
        routes=APIRouter(prefix="/telemetry")

        @routes.get("/imports/unreviewed")
        async def unreviewed():
            called.append("unreviewed")
            return {"fixture":False}

        @routes.get("/imports/{archive_id}")
        async def retained(archive_id:str):
            called.append("retained")
            return {"fixture":True}

        app.include_router(routes)
        nested=APIRouter(prefix="/api/v2/workflow")
        flow=APIRouter(prefix="/case-flow")

        @flow.get("/")
        async def reviewed_flow():
            called.append("reviewed_flow")
            return {"fixture":True}

        @flow.post("/")
        async def unknown_method():
            called.append("unexpected")
            return {"fixture":False}

        nested.include_router(flow)
        app.include_router(nested)
        with patch.object(access,"LAUNCH_PROFILE","offline"), patch.dict(os.environ,{
            "NETFUSION_OWNER_ID":OWNER,"NETFUSION_PROJECT_ID":PROJECT,"NETFUSION_SERVICE_TOKEN":TOKEN,
        }):
            client=TestClient(app)
            self.assertEqual(client.get("/telemetry/imports/fixture",headers=HEADERS).status_code,200)
            self.assertEqual(client.get("/telemetry/imports/unreviewed",headers=HEADERS).status_code,403)
            self.assertEqual(client.get("/api/v2/workflow/case-flow/",headers=HEADERS).status_code,200)
            self.assertEqual(client.post("/api/v2/workflow/case-flow/",headers=HEADERS,json={}).status_code,403)
            self.assertEqual(called,["retained","reviewed_flow"])

    def test_unknown_and_wrong_methods_are_not_admitted(self):
        self.assertNotIn(("POST","/capture-workbench/live/start"),access.OFFLINE_ROUTES)
        self.assertNotIn(("GET","/capture-workbench/interfaces"),access.OFFLINE_ROUTES)
        self.assertNotIn(("POST","/telemetry/imports/{archive_id}"),access.OFFLINE_ROUTES)
        self.assertIn(("GET","/telemetry/imports/{archive_id}"),access.OFFLINE_ROUTES)
        for category in ("cve", "mitre", "actors", "campaigns", "ioc"):
            self.assertTrue(access.offline_path_admitted("GET", "/catalog/" + category))
            self.assertTrue(access.offline_path_admitted("GET", "/catalog/" + category + "/fixture"))
            self.assertFalse(access.offline_path_admitted("POST", "/catalog/" + category))
        self.assertFalse(access.offline_path_admitted("GET", "/catalog/unreviewed"))


if __name__=="__main__":
    unittest.main()
