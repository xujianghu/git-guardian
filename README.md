# Git Guardian

AI 驱动的 Git 提交安全检测工具，采用 **3 层递进式分析管线**——正则扫描、AST 语法树分析、LLM 深度审查。

## 架构

```
git diff
  │
  ├─ 第一层：正则引擎 (~10ms)
  │   ├─ 20+ 密钥/凭证模式（AWS、GitHub、OpenAI、Stripe、JWT、私钥……）
  │   ├─ 13 条危险代码模式（eval、exec、os.system、pickle、shell=True……）
  │   └─ 大文件检测（>500KB 二进制/打包文件泄漏预警）
  │
  ├─ 第二层：Python AST 语法树分析 (~50ms)
  │   ├─ SQL 注入（字符串拼接的 execute/raw 查询）
  │   ├─ 命令注入（os.system 非常量参数、subprocess shell=True）
  │   ├─ 不安全反序列化（pickle.load/loads）
  │   ├─ 开放重定向（redirect/url_for 动态参数）
  │   └─ 硬编码配置（SECRET_KEY、API_KEY、TOKEN、DATABASE_URL）
  │
  └─ 第三层：LLM Agent (~1-5s, 可选)
      ├─ 工具调用循环：最多 5 轮自主上下文收集
      ├─ 3 个工具：read_file、get_diff_context、git_log
      └─ 8 大深度漏洞类别（正则/AST 无法覆盖）：
          权限绕过、数据暴露、竞态条件、弱加密、
          业务逻辑缺陷、安全配置错误、供应链风险
```

第一层发现代码**看起来**像什么（模式匹配）。  
第二层发现代码**结构上**有什么问题（语法树）。  
第三层发现代码**实际上**意味着什么（语义理解）。

## 安装

```bash
pip install -e .
```

### 依赖

| 包 | 是否必需 | 用途 |
|------|----------|---------|
| `click>=8.0` | 必需 | CLI 框架 |
| `rich>=13.0` | 必需 | 彩色终端输出 |
| `openai>=1.0` | 仅 LLM 模式 | 第三层 AI 分析 |

需要 Python 3.11+。

## 快速开始

```bash
cd /your/git/repo
git-guardian check
```

### 命令

```bash
# 基础用法
git-guardian check                  # 分析未暂存的修改

# Pre-commit 模式（仅检查已 git add 的文件）
git-guardian check --staged

# 跳过 LLM，仅规则检查（无需 API Key）
git-guardian check --no-llm

# 机器可读输出（CI/CD 管道用）
git-guardian check --json
```

### API 配置

设置 OpenAI API Key 以启用第三层 LLM 分析：

```bash
export OPENAI_API_KEY="sk-xxxx"

# 可选：使用其他模型（默认 gpt-4o-mini）
export GIT_GUARDIAN_MODEL="gpt-4o"

# 可选：自定义 API 地址（Ollama、DeepSeek 等）
export OPENAI_BASE_URL="https://api.openai.com/v1"
```

没有 API Key 时，使用 `--no-llm` 仅运行第一、二层——无需网络，<100ms。

### Git Hook 集成

在 `.git/hooks/pre-commit` 中添加：

```bash
#!/bin/bash
git-guardian check --staged
```

存在严重安全问题时将阻止提交。

## LLM Agent 工作原理

第三层 Agent 不是被动分类器——它会**主动调查**：

```
第1轮：LLM 发现 diff 中有可疑行
      → 调用 read_file("src/auth.py") 查看完整上下文

第2轮：LLM 审查完整文件，发现缺少权限检查
      → 调用 git_log("src/auth.py", count=5) 查看变更历史

第3轮：LLM 确认这是新增端点，没有授权控制
      → 返回结构化 JSON（不再调用工具）
```

### LLM 能发现什么（正则/AST 发现不了）

| 类别 | 示例 | 为什么只有 LLM 能做到 |
|------|------|----------------------|
| **权限绕过** | 缺少 `@require_admin` 装饰器 | 需要理解权限语义 |
| **竞态条件** | 多步数据库操作非原子性 | 需要追踪执行流程 |
| **数据暴露** | API 响应中返回了密码哈希 | 需要判断数据敏感度 |
| **弱加密** | 用 `random.random()` 生成 token 而非 `secrets` | 需要区分看似相似的 API |
| **业务逻辑** | 退款接口不校验所有权 | 纯逻辑问题，无代码模式可匹配 |
| **安全配置错误** | CORS `*` + `allow_credentials=True` | 需要综合多行配置判断 |
| **供应链风险** | 新增依赖指向已废弃的包 | 需要 diff 之外的知识 |

## 输出

### 终端输出（Rich 彩色）

```
╭──────── Git Guardian — 发现 3 个问题 ────────╮
│   1 个严重   1 个高危   1 个其他              │
╰───────────────────────────────────────────────╯

 #   严重度    类别               位置                 描述
 1   ☢ 严重    密钥泄露            config.py:5         检测到 OpenAI API Key: sk-a...
 2   ⚠ 高危    SQL注入             db.py:12            SQL 查询使用了字符串格式化...
 3   ⚡ 中危    开放重定向          login.py:30         可能存在开放重定向: redirect...

⚠ 提交被阻止：必须解决严重问题后方可提交。
```

### JSON 输出（`--json`）

```json
[
  {
    "file_path": "config.py",
    "line_number": 5,
    "severity": "critical",
    "category": "secret",
    "message": "检测到 OpenAI API Key: sk-a***...",
    "snippet": "API_KEY = \"sk-abcdefghijklmnopqrstuvwxyz123456\"",
    "source": "rule"
  }
]
```

### 退出码

| 退出码 | 含义 |
|--------|------|
| `0` | 未发现问题 |
| `1` | 发现问题（详细内容见输出） |

## 检测规则参考

### 第一层：密钥模式（20+ 厂商）

AWS、GitHub、OpenAI、Stripe、Google、Slack、Twilio、Heroku，通用密码/API Key 赋值、JWT Token、数据库连接字符串、RSA/DSA/EC/OpenSSH/PGP 私钥。

所有检测到的密钥在输出中**自动脱敏**（如 `sk-abc...xyz`）。

### 第一层：危险模式（13 条规则）

`eval()` / `exec()` 动态输入、`os.system()`、`subprocess` + `shell=True`、`pickle` 反序列化、`debug=True`、带副作用的 `assert`、`yaml.load()`、不安全的 XML 解析、`host=0.0.0.0`、临时文件竞态、弱哈希算法（MD5/SHA1）、HTTP 而非 HTTPS。

### 第二层：AST 检测（5 大类）

SQL 注入、命令注入、不安全反序列化、开放重定向、硬编码配置。

### 第三层：LLM 检测（8 大类）

权限绕过、认证缺陷、数据暴露、竞态条件、加密缺陷、业务逻辑漏洞、不安全配置、供应链风险。

## 项目结构

```
src/git_guardian/
├── __init__.py          # 包版本
├── cli.py               # Click CLI 入口
├── git_ops.py           # Git 操作（diff、文件读取、提交历史）
├── orchestrator.py      # 3 层管线编排 + 去重/合并/排序
├── agent.py             # 第三层：LLM 工具调用 Agent
├── report.py            # Rich 终端 + JSON 输出格式化
├── llm/
│   ├── __init__.py
│   ├── client.py        # OpenAI 兼容 API 封装（懒加载）
│   └── tools.py         # 工具定义（read_file、get_diff_context、git_log）
└── rules/
    ├── __init__.py
    ├── types.py          # 共享 Finding 数据类 + 严重度常量
    ├── secrets.py        # 第一层：凭证泄漏检测
    ├── patterns.py       # 第一层：危险代码模式检测
    └── ast_checker.py    # 第二层：Python AST 安全访问器
```

## License

MIT
