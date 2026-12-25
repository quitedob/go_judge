# 2026-12-25 清理仓库并加入 MIT + NO CLAUDE 许可证

## 背景

按 `agents.md` 约定整理 `go-judge` 工作目录，将临时脚本归入 `build/temp`，补充 `.gitignore`，并联网确认后加入 `MIT + NO CLAUDE` 许可证，最后把仓库上传到 GitHub。

## 变更

### 1. 忽略本地 agent 规则文件

- `.gitignore` 新增 `agents.md`，该文件只保留在本地，不上传。

### 2. 整理目录

- 新建 `build/temp/`，作为脚本和临时代码的统一存放位置；`.gitignore` 新增 `/build/`。
- 将根目录下三个临时接口测试脚本移入 `build/temp/`：
  - `test_judge_business.py`
  - `test_scheme_b.py`
  - `test_scheme_b_cpp.py`
- 将 `components/security_verify.py` 移入 `build/temp/`，并删除空的 `components/` 目录。
- 删除 0 字节的 `.dockerignore.bak`。
- 根目录的 `go-judge` 可执行文件保留在本地，已由原有 `/go-judge*` 规则忽略。

### 3. 加入 MIT + NO CLAUDE 许可证

联网检索确认 "notclaude 证书" 指 2026-12-19 由 The Shop 发布的 **MIT + NO CLAUDE License (MITNC-1.0)**，用于排除 Anthropic, PBC 及其关联方对作品的使用与训练授权。

- 来源仓库：<https://github.com/the-shop/mitnc>
- 许可证正文：<https://github.com/the-shop/mitnc/blob/main/versions/MITNC-1.0/LICENSE>
- 已按官方采用说明写入根目录 `LICENSE`（88 行，SPDX：`LicenseRef-MITNC-1.0`），版权行改为 `Copyright (c) 2026 quitedob`。
- 备注：上游 `criyle/go-judge` 原为 MIT License（Copyright (c) 2019 Yang Gao）。当前目录原本没有上游 LICENSE 文件，后续如需要，建议补充上游 MIT 归属说明。

## 上传

- 初始化本地 Git 仓库（`main` 分支），提交以上改动。
- 推送到 <https://github.com/quitedob/go_judge>。
