# 开发文件

此目录集中保存本地开发、演示、回归测试和接口资料，不属于生产服务启动所需文件。

- `test_*.py`、`test.py`：回归测试和旧调用兼容入口
- `demo.py`、`demo_server.py`、`web_demo/`：本地算法及浏览器联调演示，使用方法见 [前端演示说明](web_demo/README.md)
- `test_web_demo.py`：真实 Chromium 浏览器操作回归，Playwright 仅为可选开发依赖
- `部署验证记录.md`：本版后端与浏览器验证结果
- `参数说明.md`：原接口资料第六章的算法参数参考
- `sm4_ciphertexts.db`：历史本地测试数据库，不应复制到生产服务器
- `.vscode/`：本地编辑器设置

生产部署只需使用仓库根目录的 `DACF.py`、依赖文件、正式文档和 `deploy/` 模板；生产状态目录由 `DACF_DATA_DIR` 单独配置。接口和前端开发请从根目录的 [api.md](../api.md) 开始阅读。
