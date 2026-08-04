"""Local-only visual smoke test for the demo provider.

Run while the app is listening with GOOGLE_DRIVE_PROVIDER=mock.
"""

import os
import subprocess
import time
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright


BASE_URL = "http://127.0.0.1:32117"
PASSWORD = "demo-audit-password"
ARTIFACTS = Path(__file__).resolve().parents[1] / "artifacts"
ROOT = Path(__file__).resolve().parents[1]


def start_demo_server() -> subprocess.Popen[str]:
    environment = os.environ.copy()
    environment.update({
        "NODE_ENV": "development",
        "APP_PASSWORD": PASSWORD,
        "SESSION_SECRET": "demo-session-secret-with-at-least-32-characters",
        "GOOGLE_DRIVE_PROVIDER": "mock",
        "DEMO_MODE": "true",
        "GOOGLE_IMPERSONATED_ADMIN": "drive-auditor@example.com",
        "PRIMARY_DOMAIN": "example.com",
        "TRUSTED_DOMAINS": "example.com",
        "AUDITABLE_USER_DOMAINS": "example.com",
        "ALLOW_TEMPORARY_MANAGER_ACCESS": "true",
        "TEMPORARY_ACCESS_DEFAULT_MINUTES": "15",
        "TEMPORARY_ACCESS_MAX_MINUTES": "60",
        "PORT": "32117",
    })
    process = subprocess.Popen(
        [r"C:\Program Files\nodejs\node.exe", "src/server.js"],
        cwd=ROOT,
        env=environment,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        creationflags=subprocess.CREATE_NO_WINDOW,
    )
    for _ in range(50):
        if process.poll() is not None:
            stdout, stderr = process.communicate()
            raise RuntimeError(f"Demo server exited early.\n{stdout}\n{stderr}")
        try:
            with urllib.request.urlopen(f"{BASE_URL}/healthz", timeout=0.5) as response:
                if response.status == 200:
                    return process
        except OSError:
            time.sleep(0.1)
    process.terminate()
    raise RuntimeError("Demo server did not become ready.")


def main() -> None:
    ARTIFACTS.mkdir(exist_ok=True)
    console_errors: list[str] = []
    request_failures: list[str] = []
    server = start_demo_server()

    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(headless=True)
            page = browser.new_page(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
            page.on("console", lambda message: console_errors.append(message.text) if message.type == "error" else None)
            page.on("requestfailed", lambda request: request_failures.append(f"{request.method} {request.url}: {request.failure}"))

            page.goto(BASE_URL, wait_until="networkidle")
            page.get_by_role("heading", name="監査コンソールへログイン").wait_for()
            page.screenshot(path=ARTIFACTS / "01-login.png", full_page=True)

            page.get_by_label("アプリケーションパスワード").fill(PASSWORD)
            page.get_by_role("button", name="ログイン", exact=True).click()
            page.get_by_role("heading", name="Google Drive を監査").wait_for()
            page.screenshot(path=ARTIFACTS / "01b-target-selector.png", full_page=True)

            page.locator('#complete-mode-card').click()
            page.get_by_text("一時 Manager 権限の付与と自動復元を理解し", exact=False).click()
            page.get_by_role("button", name="監査を開始", exact=True).click()
            page.get_by_role("heading", name="経営企画・Project Aurora").wait_for(timeout=15_000)
            page.screenshot(path=ARTIFACTS / "02-audit-report.png", full_page=True)

            assert page.get_by_text("完全カバレッジ", exact=True).is_visible()
            assert page.get_by_text("一般公開されたファイル", exact=True).is_visible()
            assert page.get_by_text("一時 Manager アクセスが有効です", exact=True).is_visible()

            page.locator('[data-result-tab="files-panel"]').click()
            page.get_by_role("button", name="2026年7月 取締役会議事録の詳細を開く", exact=True).click()
            page.locator('[data-drawer-tab="drawer-content"]').click()
            page.get_by_role("button", name="本文を読み込む", exact=True).click()
            preview_text = page.locator('#preview-result pre')
            preview_text.wait_for(timeout=10_000)
            assert "決議事項" in preview_text.inner_text()
            page.screenshot(path=ARTIFACTS / "03-file-preview.png", full_page=False)

            page.get_by_role("button", name="詳細を閉じる", exact=True).click()
            page.set_viewport_size({"width": 390, "height": 844})
            page.locator('[data-result-tab="overview-panel"]').click()
            page.keyboard.press("Home")
            page.wait_for_timeout(500)
            page.screenshot(path=ARTIFACTS / "04-mobile-report.png", full_page=False)
            overflow = page.evaluate("document.documentElement.scrollWidth > document.documentElement.clientWidth")
            assert not overflow, "Mobile layout has horizontal overflow"

            page.set_viewport_size({"width": 1440, "height": 1000})
            page.on("dialog", lambda dialog: dialog.accept())
            page.get_by_role("button", name="今すぐ解除", exact=True).click()
            page.get_by_text("一時 Manager アクセスを解除しました", exact=False).wait_for(timeout=10_000)
            page.locator('#toast-region .toast button').click()

            page.get_by_role("button", name="新しい監査", exact=True).click()
            page.get_by_text("ユーザーのマイドライブ", exact=True).click()
            assert page.get_by_label("対象ユーザーのメールアドレス").input_value() == "yamada@example.com"
            assert page.get_by_text("マイドライブ監査は読み取り専用です", exact=True).is_visible()
            page.get_by_role("button", name="監査を開始", exact=True).click()
            page.get_by_role("heading", name="yamada@example.com のマイドライブ", exact=True).wait_for(timeout=15_000)
            assert page.get_by_text("外部共有先", exact=True).is_visible()
            assert page.get_by_text("対象ユーザー本人として委任実行し", exact=False).is_visible()
            page.screenshot(path=ARTIFACTS / "05-my-drive-report.png", full_page=True)

            page.locator('[data-result-tab="files-panel"]').click()
            assert page.get_by_text("新サービス計画書", exact=True).is_visible()
            assert not page.get_by_text("他ユーザーから共有された資料", exact=True).is_visible()
            page.get_by_role("button", name="新サービス計画書の詳細を開く", exact=True).click()
            page.locator('[data-drawer-tab="drawer-content"]').click()
            page.get_by_role("button", name="本文を読み込む", exact=True).click()
            my_drive_preview = page.locator('#preview-result pre')
            my_drive_preview.wait_for(timeout=10_000)
            assert "公開予定" in my_drive_preview.inner_text()

            browser.close()
    finally:
        if server.poll() is None:
            server.terminate()
            try:
                server.wait(timeout=5)
            except subprocess.TimeoutExpired:
                server.kill()

    if console_errors:
        raise AssertionError(f"Browser console errors: {console_errors}")
    if request_failures:
        raise AssertionError(f"Failed browser requests: {request_failures}")
    print("Visual smoke test passed; screenshots written to artifacts/.")


if __name__ == "__main__":
    main()
