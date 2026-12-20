## 变更摘要

<!-- 简要说明本次 PR 解决的问题、涉及的协议或模块 -->

## 协议规范核对（如涉及协议变更）

- 对应标准 / RFC：
- 影响的服务端 / 客户端行为：
- 是否有已知限制或待补齐项：

## 验证清单

- [ ] `go vet ./...` 通过
- [ ] `go test -timeout 60s ./core ./protocols/...` 通过
- [ ] `npm --prefix web run build:server` 与 `build:client` 通过
- [ ] 未误提交本地配置文件（`*-server.json`）、运行数据目录（`*-files/`）、密钥或二进制产物
- [ ] 服务端轮询快照未覆盖用户编辑中的配置（如修改了 `*Server.vue`）
