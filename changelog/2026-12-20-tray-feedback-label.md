# Changelog — 2026-12-20: 托盘菜单“反馈”更名为“聊天与反馈”

> **变更日期**：2026-12-20
>
> **版本**：v3.11.1（patch）

## 变更内容

- `win/tray.go`：`TrayCmdOpenFeedback` 菜单项标题从 `反馈 (<url>)` 改为 `聊天与反馈 (<url>)`，链接仍为 `https://chatto.4545810.xyz`，点击行为不变。
- `win/main_test.go`：同步更新托盘菜单断言，防止文案回退。
- `README.md`：同步更新托盘功能说明表中的菜单项名称。

## 验证

- `go test -count=1 -run 'TestTray' ./win/` 通过。
- GitHub Actions `ech-proxy` 工作流构建成功（run `50580154297`，Windows/Linux amd64+386 产物均产出）。
