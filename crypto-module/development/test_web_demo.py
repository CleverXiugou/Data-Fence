"""Real-browser regression; requires optional Playwright in a Python 3.8+ environment.

python3 development/test_web_demo.py --api-python /path/to/charm/python
All services, production copies and databases are isolated in temporary directories.
"""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
from urllib.request import Request, urlopen
from urllib.error import HTTPError


ROOT = Path(__file__).resolve().parent.parent


def free_port():
    with socket.socket() as connection:
        connection.bind(('127.0.0.1', 0))
        return connection.getsockname()[1]


@contextmanager
def server(python, module, cwd, data_dir, port, log_path, origins=''):
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1', PYTHONPATH=str(cwd),
               DACF_DATA_DIR=str(data_dir), DACF_CORS_ORIGINS=origins)
    with log_path.open('ab') as output:
        process = subprocess.Popen([
            python, '-B', '-m', 'uvicorn', module, '--host', '127.0.0.1',
            '--port', str(port), '--workers', '1', '--limit-concurrency', '16',
            '--timeout-keep-alive', '5'], cwd=str(cwd), env=env,
            stdout=output, stderr=subprocess.STDOUT)
        try:
            deadline = time.monotonic() + 30
            while True:
                if process.poll() is not None:
                    raise RuntimeError('Server exited: ' + log_path.read_text(errors='replace'))
                try:
                    request = Request('http://127.0.0.1:%d/v1/algorithm/genca' % port,
                                      data=b'{"action":"status"}',
                                      headers={'Content-Type': 'application/json'}, method='POST')
                    with urlopen(request, timeout=1) as response:
                        if response.status == 200:
                            break
                except HTTPError as error:
                    if error.code == 409:
                        break
                    raise
                except Exception:
                    if process.poll() is not None:
                        raise RuntimeError('Server exited: ' + log_path.read_text(errors='replace'))
                    if time.monotonic() >= deadline:
                        raise RuntimeError('Server startup timed out; see ' + str(log_path))
                    time.sleep(0.15)
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--api-python', default=sys.executable)
    parser.add_argument('--artifacts', type=Path)
    args = parser.parse_args()
    from playwright.sync_api import sync_playwright, expect

    artifacts = args.artifacts or Path(tempfile.mkdtemp(prefix='dacf-browser-results-'))
    artifacts.mkdir(parents=True, exist_ok=True)
    results = []
    page_errors = []
    api_requests = []

    def business_request_count():
        return sum(1 for item in api_requests
                   if not (item['url'].endswith('/genca') and item['body'] == '{"action":"status"}'))

    def check(label, operation):
        operation()
        results.append(label)
        print('PASS: ' + label, flush=True)

    def click_done(page, button):
        page.locator('#' + button).click()
        expect(page.locator('#clearLogBtn')).to_be_enabled(timeout=90000)

    def import_json(page, field, value):
        page.locator('#' + field).set_input_files({
            'name': 'object.json', 'mimeType': 'application/json',
            'buffer': json.dumps(value).encode('utf-8')})
        expect(page.locator('#decryptBtn')).to_be_enabled(timeout=10000)

    def paste_generated(page, key=True, ciphertext=True):
        if key:
            page.locator('#userKeyJson').fill(page.locator('#generatedKeyJson').input_value())
        if ciphertext:
            page.locator('#hybridCtJson').fill(page.locator('#generatedCtJson').input_value())

    def assert_empty_objects(page):
        for field in ('userKeyJson', 'hybridCtJson', 'generatedKeyJson', 'generatedCtJson'):
            assert page.locator('#' + field).input_value() == ''

    def assert_no_browser_storage(page):
        assert page.evaluate('localStorage.length === 0 && sessionStorage.length === 0')
        assert page.evaluate('document.cookie') == ''
        assert page.evaluate('async () => (await indexedDB.databases()).length') == 0
        assert page.evaluate('async () => (await caches.keys()).length') == 0

    def listen(page):
        page.on('pageerror', lambda error: page_errors.append(str(error)))
        page.on('request', lambda request: api_requests.append({
            'url': request.url, 'method': request.method,
            'body': request.post_data, 'headers': request.headers})
            if '/v1/algorithm/' in request.url else None)

    with tempfile.TemporaryDirectory(prefix='dacf-browser-state-') as directory:
        workspace = Path(directory)
        prod = workspace / 'production'
        prod.mkdir()
        for filename in ('DACF.py', 'ca_governance.py', 'requirements.txt', 'requirements-api.txt'):
            shutil.copy2(str(ROOT / filename), str(prod / filename))
        demo_port, api_port = free_port(), free_port()
        demo_origin = 'http://127.0.0.1:%d' % demo_port
        api_origin = 'http://127.0.0.1:%d' % api_port
        api_state = workspace / 'api-state'
        with server(args.api_python, 'development.demo_server:app', ROOT,
                    workspace / 'demo-state', demo_port, artifacts / 'demo-service.log'):
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True)
                try:
                    context = browser.new_context(viewport={'width': 1440, 'height': 1000}, accept_downloads=True)
                    page = context.new_page()
                    listen(page)
                    response = page.goto(demo_origin + '/demo/')
                    assert response.status == 200
                    check('演示 HTML/CSS/JS 加载且无脚本异常', lambda: expect(page.locator('h1')).to_have_text('让加密流程看得见'))
                    expect(page.locator('#decryption #userKeyJson')).to_be_visible()
                    expect(page.locator('#decryption #hybridCtJson')).to_be_visible()
                    check('解密区直接展示两个可编辑输入框，无需展开', lambda: None)

                    assert page.locator('#connectBtn').is_disabled()
                    assert page.locator('#globalSetupBtn').is_disabled()
                    check('选举前实例化与全局初始化不可操作', lambda: None)
                    click_done(page, 'caInitBtn')
                    check('Genca 初始化并显示三个 AA 节点', lambda: expect(page.locator('.ca-node')).to_have_count(3))
                    check('后台按真实时间自动选出 CA', lambda: expect(page.locator('.ca-node.leader')).to_have_count(1))
                    click_done(page, 'connectBtn')
                    check('当选 CA 后执行实例化', lambda: expect(page.locator('#setupResult')).to_contain_text('已实例化'))
                    click_done(page, 'globalSetupBtn')
                    check('CA 执行全局初始化', lambda: expect(page.locator('#setupResult')).to_contain_text('全局参数初始化'))
                    page.locator('#setupAllBtn').click()
                    expect(page.locator('#aaSetupProgress')).to_have_text('3 / 3')
                    check('AA1、AA2、AA3 分别初始化机构密钥', lambda: None)
                    before_requests = business_request_count()
                    click_done(page, 'decryptBtn')
                    check('缺少私钥时提示用户提供完整对象', lambda: expect(page.locator('#decryptResult')).to_contain_text('请粘贴或导入完整 user_key'))
                    assert business_request_count() == before_requests
                    click_done(page, 'setupBtn')
                    check('已存在机构 409 提示可继续', lambda: expect(page.locator('#setupResult')).to_contain_text('已存在'))

                    plaintext = '另一用户可解密 🌏 <img src=x onerror=alert(1)>'
                    page.locator('#plaintext').fill(plaintext)
                    click_done(page, 'encryptBtn')
                    check('没有用户密钥也能加密', lambda: expect(page.locator('#encryptResult')).to_contain_text('加密成功'))
                    click_done(page, 'keygenBtn')
                    assert page.locator('#userKeyJson').input_value() == ''
                    assert page.locator('#hybridCtJson').input_value() == ''
                    check('签发和加密结果不自动填入解密输入', lambda: None)
                    paste_generated(page, ciphertext=False)
                    before_requests = business_request_count()
                    click_done(page, 'decryptBtn')
                    expect(page.locator('#decryptResult')).to_contain_text('请粘贴或导入完整 hybrid_ct')
                    assert business_request_count() == before_requests
                    check('只提供密钥时拒绝解密且不发出请求', lambda: None)
                    paste_generated(page, key=False)
                    click_done(page, 'decryptBtn')
                    check('手动粘贴两个对象后解密，拥有者与用户不同且明文安全显示', lambda: expect(page.locator('.decrypted-text')).to_have_text(plaintext))
                    assert page.locator('#decryptResult img').count() == 0

                    key = json.loads(page.locator('#userKeyJson').input_value())
                    ct = json.loads(page.locator('#hybridCtJson').input_value())
                    exported = {}
                    for button, expected_object in (('exportKeyBtn', key), ('exportCtBtn', ct)):
                        with page.expect_download() as download_event:
                            page.locator('#' + button).click()
                        download = download_event.value
                        exported[button] = Path(download.path()).read_bytes()
                        downloaded = json.loads(exported[button])
                        assert downloaded == expected_object
                        download.delete()
                    check('密钥和四项密文 JSON 导出内容完整', lambda: None)
                    check('生成和手动解密均不写浏览器存储', lambda: assert_no_browser_storage(page))

                    second_context = browser.new_context(accept_downloads=True)
                    second = second_context.new_page()
                    listen(second)
                    second.goto(demo_origin + '/demo/')
                    assert second.locator('#userKeyJson').input_value() == ''
                    assert second.locator('#hybridCtJson').input_value() == ''
                    for field, button in (('keyFile', 'exportKeyBtn'), ('ctFile', 'exportCtBtn')):
                        second.locator('#' + field).set_input_files({
                            'name': 'exported.json', 'mimeType': 'application/json',
                            'buffer': exported[button]})
                        expect(second.locator('#decryptBtn')).to_be_enabled()
                    click_done(second, 'decryptBtn')
                    check('另一浏览器直接导入两份实际导出文件后解密', lambda: expect(second.locator('.decrypted-text')).to_have_text(plaintext))
                    import_json(second, 'keyFile', {'user_key': key})
                    import_json(second, 'ctFile', {'hybrid_ct': dict(ct, DO_id='OWNER_001', data_ct={})})
                    click_done(second, 'decryptBtn')
                    check('支持响应包装对象并只提交密文四项', lambda: expect(second.locator('.decrypted-text')).to_have_text(plaintext))

                    second.locator('#keyFile').set_input_files({'name': 'bad.json', 'mimeType': 'application/json', 'buffer': b'{broken'})
                    expect(second.locator('#decryptBtn')).to_be_enabled()
                    check('非法 JSON 导入就近提示错误且不覆盖有效私钥', lambda: expect(second.locator('#keyInputStatus')).to_contain_text('不是有效 JSON'))
                    assert json.loads(second.locator('#userKeyJson').input_value()) == key

                    before_requests = business_request_count()
                    second.locator('#userKeyJson').fill('{}')
                    click_done(second, 'decryptBtn')
                    expect(second.locator('#decryptResult')).to_contain_text('user_key 缺少')
                    second.locator('#userKeyJson').fill(json.dumps(key))
                    second.locator('#hybridCtJson').fill('{}')
                    click_done(second, 'decryptBtn')
                    expect(second.locator('#decryptResult')).to_contain_text('hybrid_ct 需包含')
                    second.locator('#hybridCtJson').fill('{broken')
                    click_done(second, 'decryptBtn')
                    expect(second.locator('#decryptResult')).to_contain_text('不是有效的 JSON')
                    assert business_request_count() == before_requests
                    second.locator('#hybridCtJson').fill(json.dumps(ct))
                    check('手动输入缺字段和非法 JSON 在页面拦截', lambda: None)

                    previous_key = page.locator('#userKeyJson').input_value()
                    click_done(page, 'keyUpdateBtn')
                    assert page.locator('#userKeyJson').input_value() == previous_key
                    check('更新结果不会覆盖用户手动输入的解密密钥', lambda: None)
                    paste_generated(page, ciphertext=False)
                    click_done(page, 'decryptBtn')
                    check('手动更新后的私钥可解密', lambda: expect(page.locator('.decrypted-text')).to_have_text(plaintext))
                    page.locator('#attributes').fill('ROLE:STUDENT@AA1')
                    click_done(page, 'keyRevokeBtn')
                    paste_generated(page, ciphertext=False)
                    click_done(page, 'decryptBtn')
                    check('手动撤销减少属性后返回 403', lambda: expect(page.locator('#decryptResult')).to_contain_text('HTTP 403'))

                    page.locator('#orPolicyBtn').click()
                    page.locator('#attributes').fill('ROLE:TEACHER@AA1')
                    page.locator('#gid').fill('TEACHER_002')
                    click_done(page, 'keygenBtn')
                    click_done(page, 'encryptBtn')
                    paste_generated(page)
                    click_done(page, 'decryptBtn')
                    check('手动 OR 策略只满足第二分支仍可解密', lambda: expect(page.locator('.decrypted-text')).to_have_text(plaintext))

                    file_bytes = bytes(range(256)) * 4
                    page.locator('#fileInput').set_input_files({'name': '恢复文件.bin', 'mimeType': 'application/octet-stream', 'buffer': file_bytes})
                    old_ct = page.locator('#hybridCtJson').input_value()
                    click_done(page, 'encryptBtn')
                    assert page.locator('#hybridCtJson').input_value() == old_ct
                    check('再次加密不会覆盖用户手动输入的密文', lambda: None)
                    paste_generated(page, key=False)
                    click_done(page, 'decryptBtn')
                    with page.expect_download() as download_event:
                        page.locator('.download-link').click()
                    downloaded = download_event.value
                    assert downloaded.suggested_filename == '恢复文件.bin'
                    assert Path(downloaded.path()).read_bytes() == file_bytes
                    check('选择二进制文件并下载，文件名及全部字节一致', lambda: None)

                    before_key = page.locator('#userKeyJson').input_value()
                    before_ct = page.locator('#hybridCtJson').input_value()
                    click_done(page, 'verifyBtn')
                    check('同源服务页面内 22 项场景全部通过', lambda: expect(page.locator('#verifySummary')).to_contain_text('全部通过：22 / 22'))
                    assert page.locator('#verifyRows td.pass').count() == 22
                    assert page.locator('#userKeyJson').input_value() == before_key
                    assert page.locator('#hybridCtJson').input_value() == before_ct
                    page.locator('.ca-node.leader button').click()
                    expect(page.locator('#caResult')).to_contain_text('当前无可用 CA')
                    check('模拟 CA 故障后撤销当前 CA', lambda: expect(page.locator('.ca-node.offline')).to_have_count(1))
                    check('故障后后台自动重新选出 CA', lambda: expect(page.locator('.ca-node.leader')).to_have_count(1))
                    page.locator('.ca-node.offline button').click()
                    check('旧 CA 恢复后维持新 CA', lambda: expect(page.locator('.ca-node.leader')).to_have_count(1))
                    click_done(page, 'caVerifyBtn')
                    check('浏览器运行真实换届及旧密文解密验证', lambda: expect(page.locator('#caVerifySummary')).to_contain_text('全部通过：9 项'))
                    page.screenshot(path=str(artifacts / 'desktop.png'), full_page=True,
                                    mask=[page.locator('.json:visible'), page.locator('#encryptResult')],
                                    mask_color='#20364a')

                    with server(args.api_python, 'DACF:app', prod, api_state, api_port,
                                artifacts / 'production-service.log', origins=demo_origin):
                        second.locator('#baseUrl').fill(api_origin)
                        click_done(second, 'caInitBtn')
                        check('跨域生产入口的 Genca 选举可运行', lambda: expect(second.locator('.ca-node.leader')).to_have_count(1))
                        click_done(second, 'connectBtn')
                        click_done(second, 'globalSetupBtn')
                        second.locator('#setupAllBtn').click()
                        expect(second.locator('#aaSetupProgress')).to_have_text('3 / 3')
                        click_done(second, 'setupBtn')
                        expect(second.locator('#setupResult')).to_contain_text('已存在')
                        click_done(second, 'keygenBtn')
                        second.locator('#plaintext').fill('重启后恢复：生产入口 🌏')
                        click_done(second, 'encryptBtn')
                        paste_generated(second)
                        click_done(second, 'decryptBtn')
                        check('跨域连接只有生产文件的 DACF:app 并加解密', lambda: expect(second.locator('.decrypted-text')).to_have_text('重启后恢复：生产入口 🌏'))
                        restart_key = json.loads(second.locator('#userKeyJson').input_value())
                        restart_ct = json.loads(second.locator('#hybridCtJson').input_value())
                        click_done(second, 'verifyBtn')
                        check('跨域生产入口页面内 22 项场景全部通过', lambda: expect(second.locator('#verifySummary')).to_contain_text('全部通过：22 / 22'))
                        with sqlite3.connect(str(api_state / 'api.sqlite3')) as connection:
                            tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                            assert tables == {'meta', 'authorities', 'sm4_ciphertexts', 'sqlite_sequence'}
                        check('生产状态库没有 users / ciphertexts 表', lambda: None)

                    with server(args.api_python, 'DACF:app', prod, api_state, api_port,
                                artifacts / 'production-service.log', origins=demo_origin):
                        second.reload()
                        check('刷新后生成结果与解密输入全部清空', lambda: assert_empty_objects(second))
                        second.locator('#baseUrl').fill(api_origin)
                        click_done(second, 'caStatusBtn')
                        check('生产进程重启后 Genca 状态仍可读取', lambda: expect(second.locator('.ca-node.leader')).to_have_count(1))
                        import_json(second, 'keyFile', restart_key)
                        import_json(second, 'ctFile', restart_ct)
                        click_done(second, 'decryptBtn')
                        check('生产进程停止重启、页面刷新后导入旧对象仍解密', lambda: expect(second.locator('.decrypted-text')).to_have_text('重启后恢复：生产入口 🌏'))
                        bad = dict(restart_ct, data_ct_hash='0' * 64)
                        second.locator('#hybridCtJson').fill(json.dumps(bad))
                        click_done(second, 'decryptBtn')
                        check('编辑篡改密文哈希显示 HTTP 409', lambda: expect(second.locator('#decryptResult')).to_contain_text('HTTP 409'))

                    second.locator('#baseUrl').fill('http://127.0.0.1:%d' % free_port())
                    click_done(second, 'caStatusBtn')
                    check('服务不可达显示网络错误并恢复按钮', lambda: expect(second.locator('#caResult')).to_contain_text('连接失败'))

                    page.set_viewport_size({'width': 390, 'height': 844})
                    page.screenshot(path=str(artifacts / 'mobile.png'), full_page=True,
                                    mask=[page.locator('.json:visible'), page.locator('#encryptResult')],
                                    mask_color='#20364a')
                    assert page.evaluate('document.documentElement.scrollWidth <= window.innerWidth')
                    check('390px 移动端布局无横向溢出', lambda: None)
                    click_done(page, 'clearSessionBtn')
                    assert_empty_objects(page)
                    assert page.locator('.download-link').count() == 0
                    check('清除页面数据同时清除生成结果、解密输入与恢复文件链接', lambda: None)
                    page.locator('#userKeyJson').fill(json.dumps(key))
                    page.locator('#hybridCtJson').fill(json.dumps(ct))
                    page.goto(demo_origin + '/demo/?navigation-check=1')
                    page.go_back()
                    check('离开再后退不恢复密钥和密文表单', lambda: assert_empty_objects(page))
                    check('导入、页面验证和导航后浏览器存储仍为空', lambda: assert_no_browser_storage(page))

                    valid_empty = [item for item in api_requests if item['method'] == 'POST'
                                   and item['url'].endswith(('/instance', '/global-setup'))
                                   and item['body'] is None]
                    assert len(valid_empty) >= 8
                    assert all('content-type' not in item['headers'] for item in valid_empty)
                    for item in api_requests:
                        assert 'authorization' not in item['headers']
                        if item['method'] == 'POST' and item['body']:
                            try:
                                value = json.loads(item['body'])
                            except ValueError:
                                continue
                            assert 'gp' not in value and 'context_id' not in value
                            if item['url'].endswith('/hybrid-decrypt') and 'user_key' in value:
                                assert set(value) == {'user_key', 'hybrid_ct'}
                                assert set(value['hybrid_ct']) == {'key_ct', 'key_ct_hash', 'data_ct_addr', 'data_ct_hash'}
                    check('浏览器真实请求：零字节初始化、无令牌/gp/context_id、接口七四项', lambda: None)
                    assert not page_errors, page_errors
                    check('全部操作没有未处理的 JavaScript 异常', lambda: None)
                    second_context.close()
                    context.close()
                finally:
                    browser.close()
    (artifacts / 'results.json').write_text(json.dumps({
        'passed': len(results), 'checks': results,
        'page_scenarios': {'same_origin': 22, 'production_cross_origin': 22},
        'page_errors': page_errors}, ensure_ascii=False, indent=2), encoding='utf-8')
    print('ALL PASS: %d browser checks. Artifacts: %s' % (len(results), artifacts), flush=True)


if __name__ == '__main__':
    main()
