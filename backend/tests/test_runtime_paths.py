"""App code can remain read-only; all durable state lives in configured data."""
from pathlib import Path
import pytest

def test_runtime_writes_only_configured_data(monkeypatch,tmp_path):
    data=tmp_path/"writable"
    code=tmp_path/"read_only"
    code.mkdir()
    code.chmod(0o555)
    monkeypatch.chdir(code)
    monkeypatch.setenv("NETFUSION_DATA_DIR",str(data))
    monkeypatch.delenv("UTKG_DB_URL",raising=False)
    from netfusion_investigation.lifecycle.manager import InvestigationLifecycleManager
    from netfusion_intelligence.graph.repository import GraphRepository
    from core.runtime_paths import knowledge_db_url
    try:
        manager=InvestigationLifecycleManager()
        item=manager.create_investigation("case-test","Read-only runtime test")
        assert manager.persistence.load(item.id).title=="Read-only runtime test"
        assert list((data/"investigations").glob("*.json"))
        assert (data/"artifacts").is_dir() and (data/"attachments").is_dir()
        graph=GraphRepository(db_url=knowledge_db_url())
        assert (data/"knowledge"/"utkg.db").exists()
        assert not list(code.iterdir())
    finally:
        code.chmod(0o755)

def test_readiness_storage_probe(monkeypatch,tmp_path):
    from fastapi.testclient import TestClient
    from unittest.mock import Mock
    import main
    token="readiness-placeholder-local-test-0123456789"
    owner="11111111-1111-4111-8111-111111111111";project="22222222-2222-4222-8222-222222222222"
    for k,v in {"NETFUSION_OWNER_ID":owner,"NETFUSION_PROJECT_ID":project,
                "NETFUSION_SERVICE_TOKEN":token,"NETFUSION_DATA_DIR":str(tmp_path/"data")}.items(): monkeypatch.setenv(k,v)
    monkeypatch.setattr(main.requests,"get",lambda *a,**k:Mock(status_code=200))
    monkeypatch.setattr("shutil.which",lambda *a,**k:"/usr/bin/test-binary")
    headers={"Authorization":"Bearer "+token,"X-NetFusion-User":owner,"X-NetFusion-Project":project,"X-NetFusion-Role":"OWNER"}
    result=TestClient(main.app).get("/health/readiness",headers=headers)
    assert result.status_code==200
    assert result.json()["checks"]=={"tshark":True,"nmap":True,"writable_evidence":True,"persistence":True}
    # The real storage dependency is measured by a temporary write.
    bad=tmp_path/"not-a-directory";bad.write_text("x")
    monkeypatch.setenv("NETFUSION_DATA_DIR",str(bad))
    bad_result=TestClient(main.app).get("/health/readiness",headers=headers)
    assert bad_result.status_code==503 and bad_result.json()["checks"]["writable_evidence"] is False
