# 贡献指南

感谢参与 ProtoSim 多协议模拟器的开发与完善。

## 提交与分支规范

1. 使用清晰的 [Conventional Commits](https://www.conventionalcommits.org/) 提交信息：
   - `feat(<scope>): ...` — 新功能或新协议支持
   - `fix(<scope>): ...` — Bug 修复或协议一致性修正
   - `refactor(<scope>): ...` — 重构（不改变对外行为）
   - `docs(<scope>): ...` — 文档更新
   - `chore(<scope>): ...` — 构建、依赖、仓库配置维护
   - `test(<scope>): ...` — 测试补充或修复
   - `ci(<scope>): ...` — CI 工作流变更
2. 暂存时请显式指定文件路径，避免误提交本地配置（`*-server.json`）、运行时数据（`*-files/`）、密钥证书或临时文件。
3. 请勿提交构建产物（`*.exe`、`apps/*/frontend/dist/`、`apps/*/build/`、`web/node_modules/`）。

## 提交前本地校验

```powershell
go vet ./...
go test -timeout 60s ./core ./protocols/...
npm --prefix web run build:server
npm --prefix web run build:client
```

## 新增协议的标准流程

1. 在本地 `docs/<Protocol>/` 目录整理协议规范依据与分析说明（该目录已在 `.gitignore` 中忽略，请勿提交第三方版权文档或 SDK）。
2. 在 `protocols/<name>/` 实现 `core.Factory` 与 `core.Instance`，并在 `init()` 中调用 `core.Register(...)`。
3. 在 `protocols/all/all.go` 中空导入该协议包，并按显示顺序更新 `core.SetOrder(...)`。
4. 在 `web/src/components/` 添加对应的 `*Server.vue` 与 `*Client.vue` 组件，并在 `web/src/App.vue` 中挂载。
5. 注意事项：
   - 服务端轮询刷新快照时保持 `loadSnapshot(includeConfig = false)`，避免覆盖用户正在编辑的服务配置。
   - Wails JSON 绑定结构体中避免直接暴露 `[]byte`/`[]uint8` 原始切片。
   - 补齐单元测试与回环端到端测试，运行 `go vet`、`go test` 与双端前端构建确认通过。
