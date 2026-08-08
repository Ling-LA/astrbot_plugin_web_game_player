from __future__ import annotations

import asyncio
import hashlib
import ipaddress
import json
import re
import socket
from pathlib import Path
from typing import Any
from urllib.parse import urljoin, urlparse

import aiohttp
from PIL import Image as PILImage, ImageDraw, ImageFilter
from astrbot.api import logger
from astrbot.api.event import AstrMessageEvent, filter
from astrbot.api.message_components import Image
from astrbot.api.star import Context, Star
from astrbot.core.utils.astrbot_path import get_astrbot_data_path
from playwright.async_api import async_playwright


DATA_DIR = Path(get_astrbot_data_path()) / "plugin_data" / "astrbot_plugin_web_game_player"
SCREENSHOT_DIR = DATA_DIR / "screenshots"


class WebGamePlayer(Star):
    def __init__(self, context: Context, config: dict | None = None):
        super().__init__(context, config)
        self.cfg = config or {}
        self._playwright = None
        self._browser = None
        self._sessions: dict[str, dict[str, Any]] = {}
        self._lock = asyncio.Lock()
        self._public_host_cache: set[str] = set()

    async def terminate(self):
        for session in list(self._sessions.values()):
            try:
                await session["context"].close()
            except Exception:
                pass
        self._sessions.clear()
        if self._browser:
            await self._browser.close()
        if self._playwright:
            await self._playwright.stop()

    def _session_key(self, event: AstrMessageEvent) -> str:
        origin = str(getattr(event, "unified_msg_origin", "") or "")
        if not origin:
            origin = f"{event.get_sender_id()}:{event.get_group_id()}"
        return hashlib.sha256(origin.encode("utf-8")).hexdigest()[:20]

    def _basic_url_check(self, url: str) -> str:
        value = str(url or self.cfg.get("default_url") or "https://play.mukunjin.com/").strip()
        parsed = urlparse(value)
        if parsed.scheme not in {"http", "https"}:
            raise ValueError("只允许访问 HTTP/HTTPS 网页")
        if not parsed.hostname:
            raise ValueError("网址缺少有效域名")
        if parsed.username or parsed.password:
            raise ValueError("拒绝访问包含账号或密码的 URL")
        if parsed.port not in {None, 80, 443}:
            raise ValueError("拒绝访问非标准网络端口")
        dangerous = re.compile(r"\.(?:exe|msi|bat|cmd|ps1|scr|com|jar|apk|dmg|pkg)(?:$|[?#])", re.I)
        if dangerous.search(parsed.path):
            raise ValueError("拒绝访问可执行文件或安装包链接")
        return value

    async def _assert_public_host(self, host: str):
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        if not infos:
            raise ValueError("域名无法解析")
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not ip.is_global:
                raise ValueError(f"拒绝访问内网、本机或保留地址：{ip}")

    async def _google_safe_browsing_check(self, url: str):
        api_key = str(self.cfg.get("google_safe_browsing_api_key", "") or "").strip()
        if not api_key:
            return
        endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={api_key}"
        payload = {
            "client": {"clientId": "astrbot-web-game-player", "clientVersion": "1.1.0"},
            "threatInfo": {
                "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE", "POTENTIALLY_HARMFUL_APPLICATION"],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        timeout = aiohttp.ClientTimeout(total=10)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.post(endpoint, json=payload) as response:
                if response.status != 200:
                    raise ValueError(f"在线安全检测服务返回 HTTP {response.status}")
                result = await response.json(content_type=None)
                if result.get("matches"):
                    raise ValueError("在线威胁情报判定该网址存在恶意软件、欺诈或有害内容风险")

    async def _security_check_url(self, url: str) -> dict[str, Any]:
        current = self._basic_url_check(url)
        checked = []
        timeout = aiohttp.ClientTimeout(total=15)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            for _ in range(6):
                parsed = urlparse(current)
                await self._assert_public_host(parsed.hostname or "")
                await self._google_safe_browsing_check(current)
                checked.append(current)
                try:
                    async with session.get(
                        current,
                        allow_redirects=False,
                        headers={"Range": "bytes=0-4095", "User-Agent": "AstrBot-Safe-Web-Game/1.1"},
                    ) as response:
                        if response.status in {301, 302, 303, 307, 308}:
                            location = response.headers.get("Location")
                            if not location:
                                raise ValueError("网页返回了无目标的重定向")
                            current = self._basic_url_check(urljoin(current, location))
                            continue
                        content_type = response.headers.get("Content-Type", "").lower()
                        blocked_types = ("application/x-msdownload", "application/x-executable", "application/java-archive")
                        if any(item in content_type for item in blocked_types):
                            raise ValueError("网页响应是危险的可执行文件类型")
                        return {"safe": True, "url": current, "checked_urls": checked}
                except aiohttp.ClientResponseError:
                    raise
                except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                    raise ValueError(f"网址预检失败：{exc}") from exc
        raise ValueError("网页重定向次数过多")

    async def _route_safely(self, route):
        url = route.request.url
        if url.startswith(("data:", "blob:", "about:")):
            await route.continue_()
            return
        try:
            checked = self._basic_url_check(url)
            host = (urlparse(checked).hostname or "").lower()
            if host not in self._public_host_cache:
                await self._assert_public_host(host)
                self._public_host_cache.add(host)
            await route.continue_()
        except Exception as exc:
            logger.warning("[WebGame] 已拦截页面网络请求 %s: %s", url, exc)
            await route.abort("blockedbyclient")

    async def _ensure_browser(self):
        if self._browser and self._browser.is_connected():
            return
        async with self._lock:
            if self._browser and self._browser.is_connected():
                return
            self._playwright = await async_playwright().start()
            executable = str(self.cfg.get("browser_executable", "")).strip() or None
            self._browser = await self._playwright.chromium.launch(
                headless=True,
                executable_path=executable,
                args=["--disable-gpu", "--no-first-run", "--disable-features=Translate"],
            )

    async def _get_page(self, event: AstrMessageEvent, create: bool = False):
        key = self._session_key(event)
        session = self._sessions.get(key)
        if session and not session["page"].is_closed():
            return session["page"]
        if not create:
            raise RuntimeError("当前会话还没有游戏，请先打开游戏")
        await self._ensure_browser()
        context = await self._browser.new_context(
            viewport={
                "width": max(800, int(self.cfg.get("viewport_width", 1440))),
                "height": max(600, int(self.cfg.get("viewport_height", 1000))),
            },
            locale="zh-CN",
        )
        await context.route("**/*", self._route_safely)
        page = await context.new_page()
        self._sessions[key] = {"context": context, "page": page}
        return page

    async def _sensitive_boxes(self, page) -> list[dict[str, int]]:
        return await page.evaluate(
            r"""() => {
              const boxes = [];
              const add = el => {
                const r = el.getBoundingClientRect();
                if (r.width > 0 && r.height > 0)
                  boxes.push({x: Math.floor(r.x + scrollX), y: Math.floor(r.y + scrollY), width: Math.ceil(r.width), height: Math.ceil(r.height)});
              };
              const hint = /password|passwd|pwd|api[-_ ]?key|access[-_ ]?key|secret|token|authorization|账号|账户|密码|密钥|令牌|邮箱|手机|电话|住址|地址/i;
              document.querySelectorAll('input,textarea,[contenteditable="true"]').forEach(el => {
                const meta = [el.type, el.name, el.id, el.placeholder, el.autocomplete, el.getAttribute('aria-label')].join(' ');
                if (['password','email','tel'].includes((el.type || '').toLowerCase()) || hint.test(meta)) add(el);
              });
              const secretValue = /(?:sk|pk|api|key|token|secret)[-_][A-Za-z0-9_-]{12,}|Bearer\s+[A-Za-z0-9._-]{12,}|\b(?:\d[ -]?){11,16}\b/i;
              document.querySelectorAll('body *').forEach(el => {
                if (el.children.length > 0) return;
                const text = (el.innerText || el.textContent || '').trim();
                if (text && (secretValue.test(text) || (hint.test(text) && /[:：]/.test(text)))) add(el);
              });
              return boxes.slice(0, 200);
            }"""
        )

    async def _capture_sanitized(self, event: AstrMessageEvent, page, full_page: bool = False) -> tuple[Path, int]:
        SCREENSHOT_DIR.mkdir(parents=True, exist_ok=True)
        key = self._session_key(event)
        raw = SCREENSHOT_DIR / f"{key}.raw.png"
        output = SCREENSHOT_DIR / f"{key}.sanitized.png"
        boxes = await self._sensitive_boxes(page)
        scroll = await page.evaluate("() => ({x: scrollX, y: scrollY})")
        await page.screenshot(path=str(raw), full_page=bool(full_page))
        try:
            with PILImage.open(raw) as source:
                image = source.convert("RGB")
                for box in boxes:
                    offset_x = 0 if full_page else int(scroll.get("x", 0))
                    offset_y = 0 if full_page else int(scroll.get("y", 0))
                    left = max(0, int(box["x"]) - offset_x - 4)
                    top = max(0, int(box["y"]) - offset_y - 4)
                    right = min(image.width, left + int(box["width"]) + 8)
                    bottom = min(image.height, top + int(box["height"]) + 8)
                    if right <= left or bottom <= top:
                        continue
                    region = image.crop((left, top, right, bottom)).filter(ImageFilter.GaussianBlur(radius=16))
                    image.paste(region, (left, top))
                    ImageDraw.Draw(image).rectangle((left, top, right, bottom), outline=(35, 35, 35), width=2)
                image.save(output, "PNG")
        finally:
            raw.unlink(missing_ok=True)
        return output, len(boxes)

    async def _observe(self, event: AstrMessageEvent, page, send_screenshot: bool = False):
        await page.wait_for_timeout(350)
        data = await page.evaluate(
            """() => {
              const visible = el => {
                const r = el.getBoundingClientRect();
                const s = getComputedStyle(el);
                return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
              };
              const nodes = [...document.querySelectorAll('button,input,select,textarea,a,[role="button"],[onclick]')]
                .filter(visible).slice(0, 300);
              const controls = nodes.map((el, i) => {
                el.dataset.botGameIndex = String(i);
                const r = el.getBoundingClientRect();
                return {
                  index: i, tag: el.tagName.toLowerCase(), type: el.type || '',
                  text: (el.innerText || el.value || el.getAttribute('aria-label') || el.placeholder || '').trim().slice(0, 180),
                  disabled: !!el.disabled,
                  box: {x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height)}
                };
              });
              return {title: document.title, url: location.href, text: (document.body.innerText || '').trim(), controls};
            }"""
        )
        limit = max(1000, int(self.cfg.get("max_page_text_chars", 12000)))
        data["text"] = data.get("text", "")[:limit]
        shot, redacted = await self._capture_sanitized(event, page, full_page=False)
        data["screenshot"] = str(shot)
        data["redacted_regions"] = redacted
        if send_screenshot:
            try:
                await event.send(event.chain_result([Image(file=str(shot))]))
            except Exception as exc:
                logger.warning("[WebGame] 发送截图失败: %s", exc)
                data["screenshot_send_error"] = str(exc)
        return data

    @filter.llm_tool(name="web_game_open")
    async def web_game_open(self, event: AstrMessageEvent, url: str = "", send_screenshot: bool = True) -> str:
        '''打开一个允许访问的网页小游戏并返回当前页面、控件编号和截图。用户要求开始或重开游戏时调用。
        Args:
            url(string): 游戏网址；留空打开默认的 https://play.mukunjin.com/
            send_screenshot(boolean): 是否把当前游戏画面发送到聊天
        '''
        if not self.cfg.get("enabled", True):
            return json.dumps({"ok": False, "error": "网页游戏插件已关闭"}, ensure_ascii=False)
        try:
            target = str(url or self.cfg.get("default_url") or "https://play.mukunjin.com/").strip()
            safety = await self._security_check_url(target)
            target = safety["url"]
            page = await self._get_page(event, create=True)
            await page.goto(target, wait_until="domcontentloaded", timeout=30000)
            state = await self._observe(event, page, send_screenshot)
            return json.dumps({"ok": True, "safety": safety, "state": state}, ensure_ascii=False)
        except Exception as exc:
            return json.dumps({"ok": False, "refused": True, "error": str(exc)}, ensure_ascii=False)

    @filter.llm_tool(name="web_url_safety_check")
    async def web_url_safety_check(self, event: AstrMessageEvent, url: str) -> str:
        '''在访问网页前执行安全检测，检查协议、凭据、端口、DNS/IP、危险文件、重定向和在线威胁情报。检测未通过时不得继续访问。
        Args:
            url(string): 待检测的完整网页网址
        '''
        try:
            result = await self._security_check_url(url)
            return json.dumps({"ok": True, **result}, ensure_ascii=False)
        except Exception as exc:
            return json.dumps({"ok": False, "safe": False, "refused": True, "error": str(exc)}, ensure_ascii=False)

    @filter.llm_tool(name="web_game_observe")
    async def web_game_observe(self, event: AstrMessageEvent, send_screenshot: bool = True) -> str:
        '''查看当前网页游戏状态、可交互控件编号和截图。在决定下一步操作前调用。
        Args:
            send_screenshot(boolean): 是否把当前游戏画面发送到聊天
        '''
        try:
            page = await self._get_page(event)
            return json.dumps({"ok": True, "state": await self._observe(event, page, send_screenshot)}, ensure_ascii=False)
        except Exception as exc:
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @filter.llm_tool(name="web_game_act")
    async def web_game_act(
        self,
        event: AstrMessageEvent,
        action: str,
        control_index: int = -1,
        text: str = "",
        key: str = "",
        x: float = 0,
        y: float = 0,
        send_screenshot: bool = True,
    ) -> str:
        '''操作当前网页游戏并返回操作后的完整状态。通常使用 observe 返回的 control_index。
        Args:
            action(string): click=点击控件；type=填写控件；press=向页面或控件发送按键；click_xy=点击坐标；scroll=滚动；wait=等待一秒
            control_index(number): observe 返回的控件编号；press 时可为 -1 表示整个页面
            text(string): type 时填写的文字；scroll 时为滚动像素数
            key(string): press 时的按键，例如 Enter、Space、ArrowUp
            x(number): click_xy 的横坐标
            y(number): click_xy 的纵坐标
            send_screenshot(boolean): 是否把操作后的游戏画面发送到聊天
        '''
        try:
            page = await self._get_page(event)
            op = str(action or "").strip().lower()
            selector = f'[data-bot-game-index="{int(control_index)}"]'
            if op == "click":
                await page.locator(selector).click(timeout=10000)
            elif op == "type":
                await page.locator(selector).fill(str(text))
            elif op == "press":
                target = page.locator(selector) if int(control_index) >= 0 else page.locator("body")
                await target.press(str(key or "Enter"))
            elif op == "click_xy":
                await page.mouse.click(float(x), float(y))
            elif op == "scroll":
                await page.mouse.wheel(0, float(text or 600))
            elif op == "wait":
                await page.wait_for_timeout(1000)
            else:
                raise ValueError("未知操作，可用 click/type/press/click_xy/scroll/wait")
            state = await self._observe(event, page, send_screenshot)
            return json.dumps({"ok": True, "action": op, "state": state}, ensure_ascii=False)
        except Exception as exc:
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @filter.llm_tool(name="web_game_close")
    async def web_game_close(self, event: AstrMessageEvent) -> str:
        '''关闭当前聊天会话的网页游戏，释放浏览器资源。'''
        key = self._session_key(event)
        session = self._sessions.pop(key, None)
        if not session:
            return json.dumps({"ok": True, "status": "already_closed"}, ensure_ascii=False)
        await session["context"].close()
        return json.dumps({"ok": True, "status": "closed"}, ensure_ascii=False)

    @filter.llm_tool(name="web_page_screenshot")
    async def web_page_screenshot(
        self,
        event: AstrMessageEvent,
        full_page: bool = False,
        send_image: bool = True,
    ) -> str:
        '''截取 Bot 当前访问的网页。发送前自动识别并模糊账号、密码、API Key、Token、电话、邮箱、地址等敏感区域，原图不会发送。
        Args:
            full_page(boolean): 是否截取完整长页面；false 仅截取当前窗口
            send_image(boolean): 是否把脱敏后的截图发送到聊天
        '''
        try:
            page = await self._get_page(event)
            shot, count = await self._capture_sanitized(event, page, full_page)
            if send_image:
                await event.send(event.chain_result([Image(file=str(shot))]))
            return json.dumps(
                {"ok": True, "screenshot": str(shot), "redacted_regions": count, "sent": bool(send_image)},
                ensure_ascii=False,
            )
        except Exception as exc:
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)

    @filter.llm_tool(name="web_screenshot_edit")
    async def web_screenshot_edit(
        self,
        event: AstrMessageEvent,
        operations_json: str,
        send_image: bool = True,
    ) -> str:
        '''修改最近一次已经脱敏的网页截图，支持遮挡、模糊、裁剪、缩放和添加文字；不会使用或发送未脱敏原图。
        Args:
            operations_json(string): JSON 操作数组。示例：[{"action":"blur","x":10,"y":20,"width":200,"height":80},{"action":"text","x":20,"y":20,"text":"已检查"}]；action 可为 blur、redact、crop、resize、text
            send_image(boolean): 是否发送修改后的图片
        '''
        try:
            operations = json.loads(operations_json or "[]")
            if not isinstance(operations, list) or len(operations) > 30:
                raise ValueError("operations_json 必须是最多 30 项的 JSON 数组")
            key = self._session_key(event)
            source = SCREENSHOT_DIR / f"{key}.sanitized.png"
            if not source.exists():
                page = await self._get_page(event)
                source, _ = await self._capture_sanitized(event, page, False)
            output = SCREENSHOT_DIR / f"{key}.edited.png"
            with PILImage.open(source) as opened:
                image = opened.convert("RGB")
                for op in operations:
                    if not isinstance(op, dict):
                        continue
                    action = str(op.get("action", "")).lower()
                    x, y = max(0, int(op.get("x", 0))), max(0, int(op.get("y", 0)))
                    width, height = max(1, int(op.get("width", 1))), max(1, int(op.get("height", 1)))
                    box = (x, y, min(image.width, x + width), min(image.height, y + height))
                    if action == "blur" and box[2] > x and box[3] > y:
                        image.paste(image.crop(box).filter(ImageFilter.GaussianBlur(radius=18)), (x, y))
                    elif action == "redact" and box[2] > x and box[3] > y:
                        ImageDraw.Draw(image).rectangle(box, fill=(20, 20, 20))
                    elif action == "crop" and box[2] > x and box[3] > y:
                        image = image.crop(box)
                    elif action == "resize":
                        image = image.resize((min(7680, width), min(7680, height)), PILImage.Resampling.LANCZOS)
                    elif action == "text":
                        ImageDraw.Draw(image).text((x, y), str(op.get("text", ""))[:500], fill=(255, 40, 40), stroke_width=1, stroke_fill=(255, 255, 255))
                    else:
                        if action not in {"blur", "redact", "crop", "resize", "text"}:
                            raise ValueError(f"未知截图操作：{action}")
                image.save(output, "PNG")
            if send_image:
                await event.send(event.chain_result([Image(file=str(output))]))
            return json.dumps({"ok": True, "screenshot": str(output), "sent": bool(send_image)}, ensure_ascii=False)
        except Exception as exc:
            return json.dumps({"ok": False, "error": str(exc)}, ensure_ascii=False)
