# 弱口令批量自动测试脚本（浏览器自动版）

基于 Playwright 驱动系统已安装的 Edge/Chrome 批量访问目标站点：自动寻找登录入口、识别并填写用户名/密码框、提交登录，并根据页面反馈判断是否存在弱口令；同时自动处理常见图形/交互式验证码，无法自动通过时给出验证码类型与原因并可打开手动操作窗口。

仅用于你拥有或已获得明确授权的测试目标。

## 文件说明

| 文件 | 说明 |
|---|---|
| `weakpass_auto.py` | 主程序：批量测试、结果输出（控制台 / CSV / JSON） |
| `captcha_ocr.py` | 常驻验证码识别子进程，由主程序自动拉起，无需手动运行 |
| `domains.example.txt` | 脱敏的域名列表示例，复制为 `domains.txt` 后改成自己的目标 |
| `.gitignore` | 忽略缓存、`domains.txt` 及运行结果文件，避免误传测试目标 |

## 环境依赖

- Python 3.10+（推荐 3.13，`ddddocr` 在该版本有可用 wheel）
- 主程序：`pip install playwright`，并使用系统已安装的 Edge / Chrome
- 验证码识别子进程（`captcha_ocr.py`）：`pip install ddddocr pillow numpy opencv-python`
  - 主程序会自动寻找能 `import ddddocr` 的解释器（依次尝试当前解释器及 `py -3.13` 等），无需手动指定；
  - 若找不到可用环境，验证码自动识别会被跳过并回退人工流程。

## 用法

```bash
# 测试单个域名
python weakpass_auto.py example.com

# 从文件读取域名（先复制 domains.example.txt 为 domains.txt 并填写目标）
python weakpass_auto.py --file domains.txt

# 显示浏览器窗口，观察单个域名的测试过程
python weakpass_auto.py --headed example.com

# 并发测试多个域名
python weakpass_auto.py --threads 3 --file domains.txt

# 关闭验证码自动识别，全部走人工流程
python weakpass_auto.py --no-auto-captcha --file domains.txt

# 验证码无法自动校验时不弹出浏览器窗口，只在结果中输出类型与原因
python weakpass_auto.py --no-manual-open --file domains.txt
```

不带参数直接运行时，程序会提示粘贴域名（每行一个）。

### 常用参数

| 参数 | 默认值 | 说明 |
|---|---|---|
| `domains` | — | 命令行直接传入的一个或多个域名 |
| `--file` | — | 域名列表文件，每行一个，`#` 开头为注释 |
| `--headed` | 关 | 显示浏览器窗口（默认无头后台） |
| `--channel` | `auto` | 浏览器通道：`auto` / `msedge` / `chrome` / `chromium` |
| `--threads` | `1` | 并发域名数 |
| `--timeout` | `15` | 页面打开超时（秒） |
| `--detect-wait` | `2` | 每个候选页等待登录表单出现的秒数 |
| `--wait` | `3` | 提交后等待响应/跳转的秒数 |
| `--max-candidates` | `20` | 每个域名最多尝试的候选登录页数量 |
| `--no-auto-captcha` | 关 | 关闭验证码自动识别，全部回退人工流程 |
| `--no-manual-open` | 关 | 需要人工处理验证码时不自动打开浏览器窗口 |
| `--verify-tls` | 关 | 校验 HTTPS 证书（默认忽略证书错误） |
| `--no-fallback-http` | 关 | HTTPS 失败时不回退 HTTP |
| `--output` | `weakpass_browser_results.csv` | 结果 CSV 路径 |
| `--api-output` | `discovered_login_apis.json` | 捕获到的登录接口 JSON 路径 |

## 测试账号与判定

- 默认测试账号 `admin`，测试密码 `admin123`、`123456`（可在 `weakpass_auto.py` 顶部的 `USERNAME` / `PASSWORDS` 修改）。
- 每个域名的结果分为：`有漏洞` / `无漏洞` / `需要验证码` / `无法判断`。
- 结果 CSV 列：`domain, result, password, login_url, api_method, api_url, api_fields, evidence, captcha_type, captcha_fail_reason`。

## 验证码处理

自动识别均在当前页面内完成（页面内鼠标事件 / 填表），不会另开窗口：

| 类型 | 自动处理方式 |
|---|---|
| 图形字符 / 数字 / 算术验证码 | `ddddocr` 识别，算术题自动计算结果；服务端判定错误时换图重试（同一密码最多重试 4 次） |
| 滑块拼图 | 模板匹配定位缺口，页面内按缓动轨迹拖动滑块 |
| 文字点选 | 检测文字位置并按提示顺序依次点击 |
| 单击验证（“点击完成验证”） | 页面内自动点击 |

无法自动校验时（例如旋转验证码、未接入打码平台的强风控组件：极验 / 网易易盾 / 腾讯云 / 顶象等），会：

1. 在控制台、CSV 的 `captcha_type` 与 `captcha_fail_reason` 列输出**验证码类型**与**无法自动校验的原因**；
2. 自动打开可见浏览器窗口并填好账号密码，停留在验证码界面等待手动输入后登录（加 `--no-manual-open` 则只输出结果）。

## 上传 GitHub 注意事项

- 仓库只提交 `weakpass_auto.py`、`captcha_ocr.py`、`domains.example.txt`、`README.md`、`.gitignore`。
- `.gitignore` 已忽略 `domains.txt`、`weakpass_browser_results.csv`、`discovered_login_apis.json` 和 `__pycache__/`；若测试目标或结果不宜公开，请保持忽略，并在 `git add` 后用 `git status` / `git ls-files` 确认暂存内容。
- 代码中不含密钥、Token、Cookie 或个人路径；示例域名统一使用 `example.com` 等占位域名。
