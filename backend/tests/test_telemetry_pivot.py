"""Real HTTP regression for bounded retrospective entity search, synthetic only."""
from datetime import datetime, timedelta, timezone
import hashlib
import sqlite3

import pytest

from tests.test_telemetry_api import telemetry_client, upload, file_data, conn, alert, PROJECT

TS=conn['ts']
IP='2001:db8::5'
DOMAIN='updates.example.test'


def utc(ts,offset=timezone.utc):
    return datetime.fromtimestamp(ts,offset).isoformat()


def query(kind='ip',value=IP,site_id='site-a',**extra):
    return {'kind':kind,'value':value,'site_id':site_id,'start':utc(TS),'end':utc(TS+30),**extra}


def dns(**changes):
    return {'ts':TS+2,'uid':'DNS-a','id.orig_h':'10.10.0.10','id.orig_p':53001,
            'id.resp_h':'10.10.0.53','id.resp_p':53,'proto':'udp',
            'query':'Updates.Example.Test.','qtype_name':'AAAA','rcode':0,'rcode_name':'NOERROR',
            'trans_id':100,'answers':[IP],**changes}


def put(c,h,raw,source,site='site-a',sensor='sensor-a'):
    response=upload(c,h,raw,source,site,sensor)
    assert response.status_code==200,response.text
    return response.json()['import']['id']


def get(c,h,params):
    response=c.get('/telemetry/pivot',headers=h,params=params)
    assert response.status_code==200,response.text
    assert response.headers['cache-control']=='no-store'
    return response.json()


@pytest.fixture
def archive(telemetry_client):
    c,h,_=telemetry_client
    connection={**conn,'id.orig_h':'2001:DB8:0:0:0:0:0:5','community_id':None}
    # Two accepted lines represent one normalized event. Both exact byte refs
    # must survive the search, including CRLF and no final newline.
    original=file_data(connection,b'\r\n')+file_data({**connection,'unused':'ignored'},b'')
    ids={}
    ids['start']=put(c,h,original,'zeek_conn')
    ids['same_time']=put(c,h,file_data({**connection,'uid':'second'}),'zeek_conn',sensor='sensor-b')
    ids['dns']=put(c,h,file_data(dns())+b'invalid json\n\n','zeek_dns')
    ids['domain_answer']=put(c,h,file_data(dns(uid='cname',query='alias.example.test',qtype_name='CNAME',answers=['UPDATES.EXAMPLE.TEST.'])),'zeek_dns')
    ids['lookalike']=put(c,h,file_data(dns(uid='similar',query='updates.example.test.invalid',qtype_name='CNAME',answers=['xupdates.example.test'])),'zeek_dns')
    ids['ipv6_dns']=put(c,h,file_data(dns(ts=TS+4,uid='dns-ip-source',query='service.example.test',**{'id.orig_h':IP})),'zeek_dns')
    ids['alert']=put(c,h,file_data({**alert,'timestamp':utc(TS+6),'src_ip':IP,'community_id':None}),'suricata_eve')
    ids['end']=put(c,h,file_data({**connection,'ts':TS+30,'uid':'last','id.orig_h':'2001:db8::a','id.resp_h':IP}),'zeek_conn')
    ids['outside']=put(c,h,file_data({**connection,'ts':TS+31,'uid':'outside'}),'zeek_conn')
    ids['other_site']=put(c,h,original,'zeek_conn',site='site-b')
    return ids,original


def test_pivot_exact_ip_scope_time_pagination_and_source_hashes(telemetry_client,archive):
    c,h,_=telemetry_client; ids,original=archive
    local=timezone(timedelta(hours=5,minutes=30))
    params=query(value='2001:DB8:00:0:0:00:0:5',start=utc(TS,local),end=utc(TS+30,local))
    result=get(c,h,params)
    assert result['query']=={'kind':'ip','value':IP,'site_id':'site-a',
                             'start':utc(TS).replace('+00:00','.000000Z'),
                             'end':utc(TS+30).replace('+00:00','.000000Z')}
    assert result['total']==6
    assert result['searched_imports']==9
    assert set(hit['import_id'] for hit in result['hits'])=={ids['start'],ids['same_time'],ids['dns'],ids['end'],ids['ipv6_dns'],ids['alert']}
    expected_start_ids=sorted((ids['start'],ids['same_time']))
    assert [hit['import_id'] for hit in result['hits']]==[*expected_start_ids,ids['dns'],ids['ipv6_dns'],ids['alert'],ids['end']]
    by_id={hit['import_id']:hit for hit in result['hits']}
    assert by_id[ids['start']]['matched_fields']==['src_ip']
    assert by_id[ids['dns']]['matched_fields']==['dns_answer']
    assert by_id[ids['end']]['matched_fields']==['dst_ip']
    assert by_id[ids['ipv6_dns']]['matched_fields']==['src_ip','dns_answer']
    assert by_id[ids['alert']]['matched_fields']==['src_ip']
    refs=by_id[ids['start']]['event']['source_refs']
    assert len(refs)==2
    for ref in refs:
        line=original[ref['byte_offset']:ref['byte_offset']+ref['byte_length']]
        assert ref['artifact_sha256']==hashlib.sha256(original).hexdigest()
        assert ref['line_sha256']==hashlib.sha256(line).hexdigest()
        stored=c.get(f"/telemetry/imports/{ids['start']}/line/{ref['line_number']}",headers=h)
        assert stored.status_code==200
        assert stored.json()['text'].encode()==line
        assert stored.json()['line_sha256']==ref['line_sha256']
    cov=result['coverage']
    assert cov['complete'] is cov['overall_complete'] is False
    assert cov['malformed_records']==1 and cov['blank_records']==1 and cov['duplicate_records']==1
    assert cov['events_in_window']==8 and cov['accepted_records']==10
    assert cov['matching_imports']==6 and set(cov['matched_import_ids'])==set(by_id)
    assert cov['first_seen']==result['query']['start'] and cov['last_seen']>result['query']['end']
    first=get(c,h,params|{'offset':0,'limit':2}); second=get(c,h,params|{'offset':2,'limit':2})
    third=get(c,h,params|{'offset':4,'limit':2})
    assert first['hits']+second['hits']+third['hits']==result['hits'] and first['total']==second['total']==third['total']==6
    assert get(c,h,params|{'offset':6,'limit':2})['hits']==[]
    other=get(c,h,params|{'site_id':'site-b'})
    assert other['total']==1 and other['hits'][0]['import_id']==ids['other_site']
    assert get(c,h,params|{'site_id':'unknown'})['searched_imports']==0
    assert c.get('/telemetry/pivot',headers=h|{'X-NetFusion-Role':'VIEWER'},params=params).status_code==200
    assert c.get('/telemetry/pivot',params=params).status_code==401
    assert c.get('/telemetry/pivot',headers=h|{'X-NetFusion-Project':'33333333-3333-4333-8333-333333333333'},params=params).status_code==403
    assert c.get('/telemetry/pivot',headers=h,params=params|{'project_id':'33333333-3333-4333-8333-333333333333'}).status_code==403


def test_pivot_dns_exact_query_vs_reported_answer(telemetry_client,archive):
    c,h,_=telemetry_client; ids,_=archive
    data=get(c,h,query(kind='domain',value='UPDates.Example.Test.'))
    assert data['query']['value']==DOMAIN
    assert data['total']==2
    assert {hit['import_id']:hit['matched_fields'] for hit in data['hits']}=={
        ids['dns']:['dns_query'],ids['domain_answer']:['dns_answer']}
    # Exact name only, not substring, wildcard, related domain or suffix.
    absent=get(c,h,query(kind='domain',value='example.test'))
    assert absent['total']==0 and any('not evidence of network absence' in s for s in absent['limitations'])
    unknown=get(c,h,query(kind='domain',value=DOMAIN,site_id='site-unknown'))
    assert unknown['total']==0 and unknown['searched_imports']==0
    assert any('visibility is unknown' in s for s in unknown['limitations'])


@pytest.mark.parametrize('bad',[
    {'site_id':'../site-a'}, {'kind':'anything'}, {'value':'2001:db8::5%eth0'},
    {'value':'2001:db8::/64'}, {'value':'localhost'}, {'value':' 2001:db8::5'},
    {'kind':'domain','value':'*.example.test'}, {'kind':'domain','value':'192.0.2.1'},
    {'kind':'domain','value':'updates.example.test..'}, {'start':'2025-12-25T09:20:00'},
    {'start':'2025-12-25'}, {'start':'2025-12-25T09:20:00+00:99'},
    {'start':'2025-12-25T09:20:00-00:00'}, {'start':'2025-02-30T09:20:00Z'},
    {'start':utc(TS+30)}, {'start':utc(TS+31)}, {'end':utc(TS+7*86400+1)},
    {'offset':25001},{'offset':-1},{'limit':101},{'limit':0}
])
def test_pivot_rejects_malformed_or_excessive_boundaries(telemetry_client,bad):
    c,h,_=telemetry_client
    response=c.get('/telemetry/pivot',headers=h,params=query(**bad))
    assert response.status_code==422,response.text


def test_pivot_all_retained_in_site_fail_closed_even_outside_window(telemetry_client,archive):
    c,h,path=telemetry_client; ids,_=archive
    db=path/'telemetry'/PROJECT/'archive.sqlite3'
    # A corrupt same-site import outside the requested time window cannot be
    # silently skipped based on its claimed coverage. A corrupt different-site
    # raw body is not searched; its signed manifest is still required.
    with sqlite3.connect(db) as conn_db:
        for column,bad in [('raw',b'corrupt'),('normalized',b'{}')]:
            old=conn_db.execute(f'SELECT {column} FROM imports WHERE id=?',(ids['outside'],)).fetchone()[0]
            conn_db.execute(f'UPDATE imports SET {column}=? WHERE id=?',(bad,ids['outside']));conn_db.commit()
            response=c.get('/telemetry/pivot',headers=h,params=query())
            assert response.status_code==409,response.text
            assert 'hits' not in response.json()
            conn_db.execute(f'UPDATE imports SET {column}=? WHERE id=?',(old,ids['outside']));conn_db.commit()
        old=conn_db.execute('SELECT raw FROM imports WHERE id=?',(ids['other_site'],)).fetchone()[0]
        conn_db.execute('UPDATE imports SET raw=? WHERE id=?',(b'corrupt',ids['other_site']));conn_db.commit()
        assert get(c,h,query())['total']==6
        assert c.get('/telemetry/pivot',headers=h,params=query(site_id='site-b')).status_code==409
        conn_db.execute('UPDATE imports SET raw=? WHERE id=?',(old,ids['other_site']));conn_db.commit()
    assert get(c,h,query())['total']==6


def test_pivot_respects_shared_read_worker_limit(telemetry_client):
    from api.evidence import telemetry_router as t
    c,h,_=telemetry_client
    assert t.read_slots.acquire(blocking=False)
    assert t.read_slots.acquire(blocking=False)
    try:
        assert c.get('/telemetry/pivot',headers=h,params=query()).status_code==429
    finally:
        t.read_slots.release();t.read_slots.release()
    assert get(c,h,query())['total']==0


def test_correlate_exposes_only_indirect_dns_context_for_directly_linked_connections(telemetry_client):
    c,h,_=telemetry_client
    flow={**conn,'uid':'DNS-a','id.orig_p':53001,'id.resp_h':'10.10.0.53','id.resp_p':53,'proto':'udp'}
    unrelated={**flow,'uid':'DNS-b','id.orig_p':53002,'community_id':None}
    sensor_alert={**alert,'src_port':53001,'dest_ip':'10.10.0.53','dest_port':53,'proto':'UDP'}
    a=put(c,h,file_data(flow)+file_data(unrelated),'zeek_conn')
    b=put(c,h,file_data(dns())+file_data(dns(uid='DNS-b',**{'id.orig_p':53002},query='unrelated.example.test')),'zeek_dns')
    d=put(c,h,file_data(sensor_alert),'suricata_eve')
    result=c.get('/telemetry/correlate',headers=h,params=[('ids',i) for i in (a,b,d)])
    assert result.status_code==200,result.text
    data=result.json()
    assert len(data['alerts'])==1 and len(data['correlations'])==1
    direct_id=data['alerts'][0]['related_event_ids'][0]
    assert len(data['source_links'])==1
    link=data['source_links'][0]
    assert link['related_event_id']==direct_id and link['method']=='zeek_uid'
    related={event['id']:event for event in data['related_events']}
    assert set(related)=={direct_id,link['event_id']}
    assert related[link['event_id']]['kind']=='dns'
    assert related[link['event_id']]['attributes']['query']==DOMAIN
    assert link['event_id'] not in data['alerts'][0]['related_event_ids']
    assert 'unrelated.example.test' not in str(data['related_events'])


def test_pivot_tied_events_use_source_line_order_and_enforce_response_bound(telemetry_client,monkeypatch):
    from api.evidence import telemetry_router as t
    c,h,_=telemetry_client
    line1={**conn,'id.orig_h':IP,'uid':'line-1','community_id':None}
    line2={**conn,'id.orig_h':IP,'uid':'line-2','community_id':None}
    put(c,h,file_data(line1)+file_data(line2),'zeek_conn')
    result=get(c,h,query(limit=1))
    assert result['total']==2 and result['hits'][0]['event']['uid']=='line-1'
    assert get(c,h,query(limit=1,offset=1))['hits'][0]['event']['uid']=='line-2'
    monkeypatch.setattr(t,'MAX_PIVOT_RESPONSE',64)
    response=c.get('/telemetry/pivot',headers=h,params=query())
    assert response.status_code==413 and 'hits' not in response.json()
