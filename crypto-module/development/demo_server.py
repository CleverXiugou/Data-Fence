"""浏览器演示：复用 DACF.py 的八个正式 HTTP 接口。

启动：
    python -m uvicorn development.demo_server:app --host 127.0.0.1 --port 8000 --workers 1
默认使用临时状态；指定独立的 DACF_DATA_DIR 可以验证重启恢复。
生产部署使用 DACF:app 与固定的 DACF_DATA_DIR。
"""
import logging
import os
import tempfile
from pathlib import Path

from fastapi.responses import RedirectResponse
from fastapi.staticfiles import StaticFiles

from DACF import create_app

_configured_data = os.environ.get('DACF_DATA_DIR', '').strip()
_demo_data = None if _configured_data else tempfile.TemporaryDirectory(prefix='dacf-web-demo-')
app = create_app(data_dir=_configured_data or _demo_data.name)
app.mount('/demo', StaticFiles(directory=str(Path(__file__).parent / 'web_demo'), html=True), name='demo')


@app.get('/')
def home():
    return RedirectResponse(url='/demo/')


@app.on_event('shutdown')
def cleanup_demo():
    if _demo_data is not None:
        _demo_data.cleanup()


@app.on_event('startup')
def describe_demo_storage():
    logging.getLogger('uvicorn.error').info(
        'DACF demo database: %s (%s)', app.state.service.database_path,
        'persistent' if _configured_data else 'temporary, removed on shutdown')
