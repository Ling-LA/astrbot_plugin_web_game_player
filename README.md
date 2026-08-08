# AstrBot 网页小游戏玩家

为 AstrBot 的 LLM 提供受控浏览器能力，使 Bot 可以打开和操作网页小游戏、观察页面状态、截图，并在发送截图前自动遮挡敏感信息。

## 功能

- 访问通过安全检测的任意 HTTP/HTTPS 网页
- 识别按钮、输入框等页面控件
- 点击、输入、按键、滚动、坐标点击
- 按聊天会话保持独立游戏状态
- 当前窗口或完整页面截图
- 自动模糊密码、账号、API Key、Token、邮箱、电话和地址等敏感区域
- 对脱敏截图进行模糊、遮挡、裁剪、缩放和文字标注
- 拒绝内网地址、危险端口、URL 凭据、可执行文件及危险重定向
- 可选接入 Google Safe Browsing

## LLM 工具

- `web_url_safety_check`
- `web_game_open`
- `web_game_observe`
- `web_game_act`
- `web_game_close`
- `web_page_screenshot`
- `web_screenshot_edit`

## 安装

将本仓库放入 AstrBot 的 `data/plugins/` 目录，然后安装依赖：

```powershell
python -m pip install -r requirements.txt
```

插件默认使用 Windows Edge：

```text
C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe
```

其他系统或浏览器可在插件配置中修改 `browser_executable`。如果使用 Playwright 自带 Chromium，需要另行执行：

```powershell
playwright install chromium
```

## 安全说明

网页主导航和子资源都会检查目标地址，阻止访问本机、内网和保留 IP。截图先保存为临时原图，完成敏感区域遮挡后立即删除临时原图，只发送脱敏版本。

自动检测不能保证识别所有视觉形式的敏感信息。处理高敏感页面时，建议额外通过 `web_screenshot_edit` 手动遮挡指定区域。

Google Safe Browsing 为可选功能。在插件配置中填写 `google_safe_browsing_api_key` 后启用在线威胁情报检测。

## 配置

- `enabled`：启用插件
- `default_url`：默认打开的网址
- `google_safe_browsing_api_key`：可选的 Safe Browsing API Key
- `browser_executable`：Edge 或 Chrome 路径
- `viewport_width` / `viewport_height`：浏览器视口尺寸
- `max_page_text_chars`：返回给 LLM 的页面文本上限

## 许可证

MIT

