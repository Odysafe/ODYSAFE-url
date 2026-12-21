"""Regressions for public pages, capture defaults and idle service shutdown.

Run from application/: python -B -m unittest discover -s tests -p test_public_release.py
Set ODYSAFE_TEST_BROWSER=1 in the browser image, on the fixture network, for Chromium.
"""
import asyncio
from contextlib import closing
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from jinja2 import Environment, FileSystemLoader

from app.web.main import WEB_ROOT, create_app


class Controller:
    def __init__(self):
        self.started = []

    def start(self, payload):
        self.started.append(payload)
        return {"status": "running"}

    def status(self, identifier):
        return {"status": "running"}


class PublicPages(unittest.TestCase):
    def setUp(self):
        self.directory = TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        root = Path(self.directory.name)
        self.controller = Controller()
        self.app = create_app(database_path=root / 'catalog.db', scans_root=root / 'scans',
                              testing=True, controller_client=self.controller,
                              allowed_origins=frozenset({'http://127.0.0.1:8080'}))
        self.client = self.enterContext(TestClient(self.app, base_url="http://127.0.0.1:8080"))
        self.home = self.client.get('/').text
        self.csrf = re.search(r'name="csrf" value="([^"]+)"', self.home)[1]

    def launch(self, mode, **values):
        return self.client.post('/sessions/start', data={
            'csrf': self.csrf, 'url': 'http://fixture-server:8000/simple.html',
            'mode': mode, 'network_policy': 'fixture', **values,
        }, headers={'Origin': 'http://127.0.0.1:8080'}, follow_redirects=False)

    def test_all_templates_compile_and_public_pages_render_in_both_languages(self):
        env = Environment(loader=FileSystemLoader(WEB_ROOT / 'templates'))
        for name in env.list_templates():
            with self.subTest(template=name):
                env.get_template(name)
        for language in ('fr', 'en'):
            self.client.cookies.set('odysafe_language', language)
            for path in ('/', '/engines', '/engines/yara', '/engines/ioc',
                         '/engines/dns', '/sessions', '/scans', '/settings', '/system'):
                with self.subTest(language=language, path=path):
                    self.assertEqual(self.client.get(path).status_code, 200)
            error = self.client.get('/missing', headers={'Accept': 'text/html'})
            self.assertEqual(error.status_code, 404)
            self.assertIn('text/html', error.headers['content-type'])

    def test_application_reports_its_release_version(self):
        from app import __version__
        self.assertEqual(self.app.version, __version__)

    def test_system_uses_the_served_htmx_bundle_version(self):
        static = Path(self.directory.name) / "static"
        static.mkdir()
        bundle = static / "htmx.min.js"
        with patch("app.web.main.WEB_ROOT", static.parent):
            for version in ("2.0.11", "2.1.0-beta.1"):
                with self.subTest(version=version):
                    bundle.write_text(f'const htmx={{version:"{version}"}};', encoding="utf-8")
                    response = self.client.get("/system")
                    self.assertIn(f"Interface HTMX</span><strong>{version}</strong>",
                                  re.sub(r"<!--.*?-->", "", response.text))
            bundle.unlink()
            response = self.client.get("/system")
            self.assertIn("Interface HTMX</span><strong>Non disponible</strong>",
                          re.sub(r"<!--.*?-->", "", response.text))

    def test_interactive_is_selected(self):
        self.assertRegex(self.home, r'name="mode" value="interactive" checked')
        self.assertNotRegex(self.home, r'name="mode" value="automatic" checked')

    def test_automatic_defaults_to_nine_seconds(self):
        response = self.launch('automatic')
        self.assertEqual(response.status_code, 303)
        self.assertEqual(self.controller.started[0]['timeout_seconds'], 9)
        with self.app.state.database.connect() as connection:
            row = connection.execute('SELECT mode,timeout_seconds FROM capture_sessions').fetchone()
        self.assertEqual(tuple(row), ('automatic', 9))

    def test_interactive_keeps_its_own_default_duration(self):
        self.launch('interactive')
        self.assertEqual(self.controller.started[0]['timeout_seconds'], 90)

    def test_short_invalid_durations_never_reach_controller(self):
        for mode, seconds in [('automatic', 8), ('interactive', 9)]:
            with self.subTest(mode=mode):
                response = self.launch(mode, timeout_seconds=seconds)
                self.assertIn('Invalid+capture+parameters', response.headers['location'])
        self.assertEqual(self.controller.started, [])

    def test_custom_nine_second_automatic_duration(self):
        self.launch('automatic', duration_mode='custom', custom_duration=9, duration_unit='seconds')
        self.assertEqual(self.controller.started[0]['timeout_seconds'], 9)


class IdleShutdown(unittest.TestCase):
    def test_backup_exits_on_term_without_waiting_for_hourly_sleep(self):
        with TemporaryDirectory() as directory:
            root = Path(directory)
            with closing(sqlite3.connect(root / 'catalog.db')) as connection:
                connection.execute('CREATE TABLE evidence (id INTEGER)')
            env = dict(os.environ, ODYSAFE_DB_PATH=str(root / 'catalog.db'),
                       ODYSAFE_BACKUP_DIR=str(root / 'backups'))
            subprocess.run([sys.executable, '-B', '-m', 'app.maintenance', '--once'], env=env, check=True,
                           stdout=subprocess.DEVNULL)
            process = subprocess.Popen([sys.executable, '-B', '-m', 'app.maintenance'], env=env)
            try:
                time.sleep(0.5)
                process.terminate()
                self.assertEqual(process.wait(timeout=3), 0)
                with closing(sqlite3.connect(root / 'catalog.db')) as connection:
                    self.assertEqual(connection.execute('PRAGMA quick_check').fetchone()[0], 'ok')
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()


@unittest.skipUnless(os.environ.get('ODYSAFE_TEST_BROWSER') == '1', 'requires Chromium and fixture network')
class BrowserCapture(unittest.TestCase):
    def test_relation_overview_handles_cycles_and_unattributed_requests(self):
        from playwright.sync_api import sync_playwright

        with TemporaryDirectory() as directory:
            root = Path(directory)
            scan = root/'scans'/'a471fbb8-b0c6-48bf-b095-7cab088dc37b'
            scan.mkdir(parents=True)

            def entry(host, referer=None, kind='document', method='GET'):
                headers = [{'name': 'Referer', 'value': f'https://{referer}/'}] if referer else []
                return {'request': {'url': f'https://{host}/', 'method': method, 'headers': headers},
                        'response': {'status': 200, 'content': {}}, '_resourceType': kind}

            entries = [entry('origin.test'), entry('next.test', 'origin.test'),
                       entry('origin.test', 'next.test'), entry('unlinked.test'),
                       entry('group-source.test'), entry('group-peer.test', 'group-source.test')]
            entries.extend(entry(f'dependency-{index}.test', 'next.test', 'fetch', 'POST') for index in range(25))
            (scan/'network.har').write_text(json.dumps({'log': {'entries': entries}}))
            (scan/'report.json').write_text(json.dumps({
                'overview': {'submitted_url': 'https://origin.test/'},
                'navigation': {'observed_redirects': [
                    {'source': 'https://origin.test/', 'target': 'https://next.test/', 'status': 302},
                ]},
                'analysis_status': 'completed',
            }))
            app = create_app(database_path=root/'catalog.db', scans_root=root/'scans', testing=True)
            with TestClient(app) as client:
                response = client.get(f'/scans/{scan.name}?section=navigation')
                self.assertEqual(response.status_code, 200)
                html = response.text

            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(channel='chromium')
                try:
                    page = browser.new_page(viewport={'width': 1400, 'height': 850})
                    page_errors = []
                    page.on('pageerror', lambda error: page_errors.append(str(error)))
                    page.route('**/*', lambda route: route.fulfill(body=html, content_type='text/html')
                               if route.request.url == 'https://graph.test/' else route.abort())
                    page.goto('https://graph.test/')
                    page.add_script_tag(content=(WEB_ROOT/'static/i18n-catalog.js').read_text())
                    page.add_script_tag(content=(WEB_ROOT/'static/i18n.js').read_text())
                    page.add_script_tag(content=(WEB_ROOT/'static/relations.js').read_text())
                    graph = page.locator('[data-relation-svg]')
                    self.assertFalse(page_errors, page_errors)
                    self.assertTrue(graph.locator('[data-node="host:dependency-0.test"]').count(),
                                    page.locator('[data-relation-heading]').all_text_contents())
                    self.assertFalse(graph.locator('[data-node="host:unlinked.test"]').count())
                    self.assertIn('unlinked.test', page.locator('[data-relation-isolated-list]').text_content())
                    forward = graph.get_by_role('button', name=re.compile(r'^origin\.test → next\.test'))
                    self.assertEqual(forward.count(), 1)
                    self.assertTrue(graph.get_by_role('button', name=re.compile(r'^next\.test → origin\.test')).count())
                    fetch = graph.get_by_role('button', name=re.compile(r'^next\.test → dependency-0\.test'))
                    fetch.focus()
                    fetch.press('Enter')
                    evidence = page.locator('[data-relation-details]').text_content()
                    self.assertIn('Fetch × 1', evidence)
                    self.assertIn('POST × 1', evidence)
                    self.assertIn('Referer', evidence)
                    page.locator('[data-relation-next]').click()
                    self.assertTrue(graph.locator('[data-node="host:dependency-24.test"]').count())
                    self.assertTrue(graph.locator('[data-node="host:group-peer.test"]').count())
                    page.locator('[data-relation-search]').fill('https://dependency-20.test/example')
                    self.assertTrue(graph.locator('[data-node="host:dependency-20.test"]').count())
                    self.assertTrue(graph.locator('[data-node="host:next.test"]').count())
                    self.assertFalse(graph.locator('[data-node="host:dependency-21.test"]').count())
                finally:
                    browser.close()

    def test_overlapping_identical_downloads_keep_separate_evidence_under_the_cap(self):
        from playwright.async_api import Download
        from playwrightcapture import Capture
        from app.capture import capture
        from app.config import load_profiles, select_profile

        open_page = Capture.open_page
        save_as = Download.save_as
        saving = 0
        both_saving = asyncio.Event()

        async def open_and_download(engine, page, *args, **kwargs):
            await open_page(engine, page, *args, **kwargs)
            for _ in range(3):
                await page.locator('#download').click()

        async def overlapping_save(download, path):
            nonlocal saving
            saving += 1
            if saving == 2:
                both_saving.set()
            await asyncio.wait_for(both_saving.wait(), 4)
            await save_as(download, path)

        _, profile = select_profile(load_profiles(), 'desktop')
        profile = dict(profile, timeout_ms=9000, _allowed_origins=['http://fixture-server:8000'])
        with TemporaryDirectory() as directory, \
                patch.object(Capture, 'open_page', open_and_download), \
                patch.object(Download, 'save_as', overlapping_save), \
                patch('app.capture.playwright_adapter.MAX_CAPTURED_DOWNLOADS', 2):
            root = Path(directory)
            asyncio.run(capture('http://fixture-server:8000/stage9.html', root, profile))
            collected = json.loads((root / 'downloads.json').read_text())
            self.assertEqual([item['status'] for item in collected], ['collected', 'collected'])
            self.assertEqual(len({item['stored_name'] for item in collected}), 2)

    def test_automatic_preserves_evidence_and_finishes_without_a_stop_request(self):
        from playwrightcapture import Capture
        from app.capture import capture
        from app.config import load_profiles, select_profile
        from app.reporting import build_report
        async def stalled_storage(engine, page, *args, **kwargs):
            engine.errors.extend(['Unable to get the OPFS', 'Unable to get the IndexedDB'])
            await asyncio.Event().wait()

        _, profile = select_profile(load_profiles(), 'desktop')
        profile = dict(profile, timeout_ms=9000, _allowed_origins=['http://fixture-server:8000'])
        with TemporaryDirectory() as directory:
            root = Path(directory)
            started = time.monotonic()
            with patch.object(Capture, '_safe_get_storage_state', stalled_storage), \
                    patch('app.capture.playwright_adapter.STORAGE_STATE_TIMEOUT', 0.1):
                result = asyncio.run(capture('http://fixture-server:8000/stage9.html', root, profile))
            self.assertEqual(result['status'], 'completed', result)
            self.assertEqual(result['errors'], [])
            self.assertIn('Unable to get the OPFS', result['warnings'])
            self.assertIn('Unable to get the IndexedDB', result['warnings'])
            self.assertIn('Unable to get the storage (timeout).', result['warnings'])
            self.assertGreaterEqual(time.monotonic() - started, 9)
            for name in ('network.har', 'dom.html', 'screenshot.png', 'cookies.json', 'browser_events.json'):
                self.assertTrue((root / name).is_file(), name)
            self.assertTrue(json.loads((root / 'network.har').read_text())['log']['entries'])
            self.assertIn('Unable to get the OPFS', build_report(root)['warnings'])

    def test_duration_switches_in_real_browser(self):
        from playwright.sync_api import sync_playwright
        with TemporaryDirectory() as directory:
            root = Path(directory)
            app = create_app(database_path=root / 'db', scans_root=root / 'scans',
                             testing=True, controller_client=Controller())
            with TestClient(app) as client:
                html = client.get('/').text
            with sync_playwright() as playwright:
                browser = playwright.chromium.launch(headless=True, channel="chromium")
                try:
                    page = browser.new_page()
                    # Keep all application assets local; only the scripts under test execute.
                    page.route('**/*', lambda route: route.abort())
                    page.set_content(html)
                    page.evaluate("window.ODYSAFE_I18N={setText:(n,s)=>n.textContent=s}; crypto.randomUUID=()=>String(Math.random())")
                    page.add_script_tag(content=(WEB_ROOT / 'static/app.js').read_text())
                    self.assertTrue(page.locator('[name=mode][value=interactive]').is_checked())
                    self.assertEqual(page.locator('[name=timeout_seconds]').input_value(), '90')
                    page.locator('[name=mode][value=automatic]').check()
                    self.assertEqual(page.locator('[name=timeout_seconds]').input_value(), '9')
                    self.assertEqual(page.locator('[name=timeout_seconds]').evaluate('(n)=>n.nextElementSibling.textContent'), '9 s')
                    page.locator('[name=mode][value=interactive]').check()
                    self.assertEqual(page.locator('[name=timeout_seconds]').input_value(), '90')
                    self.assertTrue(page.locator('[name=timeout_seconds] option[value="9"]').evaluate('(n)=>n.disabled'))
                    for stylesheet in ('app.css', 'cti-theme.css'):
                        page.add_style_tag(content=(WEB_ROOT / 'static' / stylesheet).read_text())
                    page.locator('.cti-capture-options > summary').click()
                    page.locator('[name=duration_mode]').evaluate("""select => {
                        select.value = 'custom';
                        select.dispatchEvent(new Event('change', {bubbles: true}));
                    }""")
                    duration_mode = page.locator('[name=duration_mode] + .select-trigger')
                    custom_duration = page.locator('[name=custom_duration]')
                    self.assertTrue(custom_duration.is_visible())
                    self.assertAlmostEqual(duration_mode.bounding_box()['y'], custom_duration.bounding_box()['y'], delta=1)
                finally:
                    browser.close()

    def test_controller_shutdown_finalizes_active_automatic_and_interactive_captures(self):
        import urllib.request
        import uuid
        for mode in ('automatic', 'interactive'):
            with self.subTest(mode=mode), TemporaryDirectory() as directory:
                root = Path(directory)
                env = dict(os.environ, ODYSAFE_CONTROLLER_TOKEN='local-regression-test',
                           ODYSAFE_DATA_DIR=str(root), ODYSAFE_ALLOWED_ORIGINS='http://fixture-server:8000')
                process = subprocess.Popen([sys.executable, '-B', '-m', 'app.orchestration.controller'],
                                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                def request(path, payload=None):
                    raw = json.dumps(payload).encode() if payload is not None else None
                    req = urllib.request.Request('http://127.0.0.1:8765' + path, data=raw,
                                                 headers={'X-ODYSAFE-Token': 'local-regression-test',
                                                          'Content-Type': 'application/json'})
                    with urllib.request.urlopen(req, timeout=2) as response:
                        return json.load(response)
                try:
                    deadline = time.monotonic() + 10
                    while True:
                        try:
                            request('/healthz')
                            break
                        except OSError:
                            if time.monotonic() > deadline:
                                self.fail('Controller did not become ready')
                            time.sleep(0.1)
                    session_id, scan_id = str(uuid.uuid4()), str(uuid.uuid4())
                    request('/v1/sessions', dict(session_id=session_id, scan_id=scan_id,
                            url='http://fixture-server:8000/stage9.html', mode=mode,
                            profile='desktop', timeout_seconds=60, network_policy='fixture'))
                    deadline = time.monotonic() + 20
                    while request('/v1/sessions/' + session_id)['status'] != 'running':
                        if time.monotonic() > deadline:
                            self.fail('Capture did not start')
                        time.sleep(0.1)
                    time.sleep(2)
                    process.terminate()
                    self.assertEqual(process.wait(timeout=42), 0)
                    evidence = root / 'scans' / scan_id
                    metadata = json.loads((evidence / 'meta.json').read_text())
                    self.assertEqual(metadata['status'], 'completed', metadata)
                    self.assertTrue((evidence / 'network.har').is_file())
                    self.assertTrue((evidence / 'report.json').is_file())
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait()
