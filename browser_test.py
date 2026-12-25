"""Actual Chromium smoke test with ZIP upload, export, filters and mobile viewport."""
import io,json,os,threading,zipfile
from http.server import ThreadingHTTPServer,SimpleHTTPRequestHandler
from pathlib import Path
from playwright.sync_api import sync_playwright,expect
os.chdir(Path(__file__).parent)
server=ThreadingHTTPServer(('127.0.0.1',0),SimpleHTTPRequestHandler)
threading.Thread(target=server.serve_forever,daemon=True).start()
def archive(files):
    b=io.BytesIO()
    with zipfile.ZipFile(b,'w',zipfile.ZIP_DEFLATED) as z:
        for name,value in files.items():z.writestr(name,value)
    return b.getvalue()
def upload(page,source,target):
    for key,files in [('source',source),('target',target)]:
        page.locator('#'+key).set_input_files({'name':key+'.zip','mimeType':'application/zip','buffer':archive(files)})
    page.locator('#run').click()
    expect(page.locator('#status')).to_contain_text('Audit complete')
with sync_playwright() as p:
    browser=p.chromium.launch(executable_path=os.environ.get('CHROMIUM_PATH') or None,headless=True,args=['--no-sandbox'])
    ctx=browser.new_context(viewport={'width':1280,'height':900},accept_downloads=True)
    page=ctx.new_page()
    errors=[]; external=[]
    page.on('pageerror',lambda e:errors.append(str(e)))
    page.on('request',lambda r:external.append(r.url) if not r.url.startswith('http://127.0.0.1:') else None)
    page.goto(f'http://127.0.0.1:{server.server_port}/')
    page.locator('#demo').click()
    expect(page.locator('#score')).to_have_text('50%')
    expect(page.locator('#relations')).to_have_text('100%')
    page.locator('#filter').select_option('missing')
    expect(page.locator('#rows tr')).to_have_count(1)
    expect(page.locator('#rows')).to_contain_text('assets/photo.bin')
    page.locator('#filter').select_option('all')
    page.locator('#search').fill('budget')
    expect(page.locator('#rows tr')).to_have_count(1)
    page.locator('#search').fill('')
    with page.expect_download() as dl:page.locator('#download').click()
    report=json.loads(dl.value.path().read_text())
    assert report['schema']=='exitcheck.audit.v1' and len(report['source']['root'])==64
    upload(page,{'doc.md':'[photo](photo.png)','photo.png':'test'}, {'doc.md':'[photo](photo.png)'})
    expect(page.locator('#score')).to_have_text('50%')
    expect(page.locator('#broken')).to_have_text('1')
    expect(page.locator('#relations')).to_have_text('0%')
    upload(page,{'<script>alert(1)</script>.md':'text'}, {'<script>alert(1)</script>.md':'text'})
    expect(page.locator('#rows')).to_contain_text('<script>alert(1)</script>.md')
    assert not page.locator('#rows script').count()
    page.locator('#source').set_input_files({'name':'invalid.zip','mimeType':'application/zip','buffer':b'bad zip'})
    page.locator('#run').click()
    expect(page.locator('#status')).to_contain_text('Not a valid ZIP archive')
    expect(page.locator('#results')).to_be_hidden()
    page.locator('#demo').click();expect(page.locator('#score')).to_have_text('50%')
    page.screenshot(path='dashboard.png',full_page=True)
    assert not errors,errors
    assert not external,external
    print('PASS desktop: demo, real ZIPs, broken links, filter/search, JSON download, hostile filename, invalid ZIP, no external requests or JS errors')
    mobile=browser.new_context(viewport={'width':390,'height':844},is_mobile=True,has_touch=True).new_page()
    mobile.goto(f'http://127.0.0.1:{server.server_port}/')
    mobile.locator('#demo').click();expect(mobile.locator('#score')).to_have_text('50%')
    assert mobile.evaluate('document.documentElement.scrollWidth <= innerWidth')
    print('PASS mobile: demo flow and no horizontal page overflow')
    browser.close()
server.shutdown()
