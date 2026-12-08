from pathlib import Path
import json
import zipfile
import pytest
from aftercompile.source import load, Snapshot
from aftercompile.engine import scan
from aftercompile.report import generate
from aftercompile.cli import main


def by_id(report):
    return {r['id']:r for r in report['rules']}


def test_catalogue():
    r=scan(Snapshot({},set()))
    assert r['catalogue_count']==194
    assert len(by_id(r))==194
    assert sum(r['summary'].values())==194
    assert by_id(r)['S51']['status']=='not_verified'
    assert by_id(r)['S20']['status']=='not_verified'

@pytest.mark.parametrize('rule,path,unsafe,safe',[
    ('S15','app.py','api_key = "SYNTHETIC0123456789"','api_key = os.getenv("API_KEY")'),
    ('S18','app.py','app.config["SECRET_KEY"] = "synthetic-secret"','app.config["SECRET_KEY"] = os.getenv("SECRET_KEY")'),
    ('S24','app.py','db.execute(f"SELECT name FROM users WHERE id={x}")','db.execute("SELECT name FROM users WHERE id=?", (x,))'),
    ('S35','app.py','eval(user_input)','int(user_input)'),
    ('S41','app.py','app.run(debug=True)','app.run(debug=False)'),
    ('S25','app.vue','<div v-html="x"></div>','<div>{{ x }}</div>'),
    ('S49','schema.sql','ALTER TABLE users DISABLE ROW LEVEL SECURITY;','ALTER TABLE users ENABLE ROW LEVEL SECURITY;'),
    ('S50','firestore.rules','allow read, write: if true;','allow read: if request.auth != null;'),
    ('C10','app.py','try:\n    run()\nexcept Exception:\n    pass','try:\n    run()\nexcept ValueError:\n    raise'),
    ('V06','app.py','def feature():\n    pass','def feature():\n    return 1'),
    ('V09','app.py','requests.get(url, verify=False)','requests.get(url, verify=True)'),
    ('P03','query.sql','SELECT * FROM users','SELECT id FROM users'),
    ('P20','app.js','setInterval(fetchData, 10)','fetchData()'),
    ('U04','index.html','<img src="x.png">','<img src="x.png" alt="Example">'),
    ('F01','index.html','<a href="missing.html">go</a>','<a href="#main">go</a>'),
    ('D15','app.py','def broken(:','def working():\n    return 1'),
])
def test_signals(rule,path,unsafe,safe):
    assert by_id(scan(Snapshot({path:unsafe},{path})))[rule]['findings']
    assert not by_id(scan(Snapshot({path:safe},{path})))[rule]['findings']


@pytest.mark.parametrize('name',['../outside.py','/absolute.py','C:/evil.py','a\\..\\b.py'])
def test_reject_zip(tmp_path,name):
    path=tmp_path/'project.zip'
    with zipfile.ZipFile(path,'w') as z: z.writestr(name,'x')
    with pytest.raises(ValueError): load(path)


def test_archive_and_outputs(tmp_path):
    p=tmp_path/'sample.zip'
    with zipfile.ZipFile(p,'w') as z:
        z.writestr('repo/app.py','api_key = "SYNTHETIC0123456789"')
    s=load(p)
    assert 'app.py' in s.files
    out=tmp_path/'out'
    assert main(['scan',str(p),'-o',str(out),'--fail-on-high','--no-open'])==1
    assert set(x.name for x in out.iterdir())=={'report.html','report.pdf','report.md','report.json','master_fix_prompt.md'}
    for f in out.iterdir():
        assert b'SYNTHETIC0123456789' not in f.read_bytes()
    assert main(['scan',str(p),'-o',str(out),'--no-open'])==2


def test_report_escapes_paths(tmp_path):
    path='[bad](https://example.invalid)<img>.py'
    report=scan(Snapshot({path:'eval(x)'},{path}))
    generate(report,tmp_path/'reports')
    text=(tmp_path/'reports/report.html').read_text()
    assert '<img>.py' not in text
    assert '&lt;img&gt;.py' in text


def test_site_markup():
    root=Path(__file__).resolve().parents[1]
    snapshot=load(root)
    report=scan(snapshot)
    for r in report['rules']:
        assert not any(f['path'].startswith('docs/') for f in r['findings']), r['id']
    text=(root/'docs/index.html').read_text()
    assert 'Content-Security-Policy' in text
    assert '<script' not in text
