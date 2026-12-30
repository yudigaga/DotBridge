# 完整包发布清单

每个正式版本提供可从空目录安装的完整 ZIP 和一份外部 `SHA256SUMS`。正式包应包含该版本的全部公开源码、安装入口、运行依赖、使用文档、配置示例、测试及第三方许可。用户仍需提供自己的 Node.js 环境、域名证书、账号和授权。完整包不依赖旧版、不要求用户先套用增量补丁。

## 在独立目录准备版本

1. 核对 GitHub 当前默认分支、最新正式版及拟用标签。保留默认分支上已有的文件、文档和许可证。明确本版本交付的功能，并核实运行代码来源。
2. 更新 `package.json`、`package-lock.json`、README、安装示例和更新记录的版本号。改动流程时同步更新[流程图](flow.md)。本地部署配置、个人规则、令牌、临时票据、私有提供方、证书、数据库和日志均不得提交。
3. 仅暂存本次拟发布文件。生成源清单后再暂存清单，检查全部修改。Git 中的清单只核对仓库里的文件。

```bash
npm ci --ignore-scripts
npm run release:manifest
git add SHA256SUMS
git diff --cached --check
git diff --cached --stat
```

## 构建和独立验证

在已审查提交的干净检出中执行。`release:pack` 的输出目录必须尚不存在。版本取自 `package.json`。只有在依赖及许可明确、锁文件匹配并复核打包范围后才可调整打包清单。

```bash
npm ci --omit=dev --ignore-scripts
npm run release:pack -- ../release-assets
cd ../release-assets
sha256sum -c SHA256SUMS
unzip -q dotbridge-v*-full.zip -d ../install-check
cd ../install-check
sha256sum --quiet -c SHA256SUMS
npm run test:install
```

- 将完整 ZIP 解压到无父级依赖的隔离目录。禁止用已有配对、在用端口或私人数据。只用包内依赖，在新的家目录中验证初始化、配对存储、证书和闭态 API，以及 OAuth 发现和 MCP 工具。真实扫码必须由账号本人在其私人终端完成。合成测试与真机验收分开记录。
- 对发布变更执行对应测试，完整回归使用 `npm test`。Windows 和 Linux 分别核实适用的权限边界。明确报告未通过、跳过、未重跑及待实测项目。
- ZIP 内的 `SHA256SUMS` 包括运行依赖，外部同名文件只校验 ZIP。核对包内源码与已审查提交中的原始字节一致，清单本身除外。GitHub 自动生成的源码压缩包不含安装好的依赖。

## 发布与回读

取得发布授权后，再确认远端基线没有漂移、目标标签未占用。仅快进推送，禁止覆盖现有标签。正式 Release 标题和标签需与完整包版本相同。上传 ZIP 和外部清单，发布说明用作正文。用无登录状态下载实际附件并复算 SHA-256，核实最新版本、标签、提交和仓库简介。

保留各版交付物及校验记录。发现错误时保留既有发布记录，修复后使用新版本。部署回退见[升级与回退](setup.md#升级与回退)。
