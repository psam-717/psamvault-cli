"""``psamvault open``: what the command says and when it ends. No browser is started here;
test_login_flow.py signs in to websites in a real one.
"""
import json
from unittest.mock import AsyncMock, MagicMock

import pytest
from typer.testing import CliRunner

from command import browser_commands
from login_flow import build_result


_MISSING = (
    "BrowserType.launch: Executable doesn't exist at C:\\ms-playwright\\chromium-1260\\chrome.exe\n"
    "Please run the following command to download new browsers:\n    playwright install"
)


@pytest.fixture
def no_browser(monkeypatch):
    """``open`` up to the launch, which fails with the text the test sets."""
    failure = {}

    async def launch(**_kwargs):
        raise RuntimeError(failure["text"])

    _use_playwright(monkeypatch, launch)
    return failure


def _use_playwright(monkeypatch, launch):
    playwright = MagicMock()
    playwright.__aenter__ = AsyncMock(return_value=playwright)
    playwright.__aexit__ = AsyncMock(return_value=False)
    playwright.chromium.launch = launch
    monkeypatch.setattr("playwright.async_api.async_playwright", lambda: playwright)
    session = {"access_token": "a", "refresh_token": "r"}
    monkeypatch.setattr(browser_commands.api_client, "ensure_session", lambda: session)
    monkeypatch.setattr(browser_commands.api_client, "get_vault_entry", lambda **_kwargs: {})
    monkeypatch.setattr(browser_commands, "open_row", lambda *_args: {"username": "u", "password": "p"})


def test_a_browser_that_is_not_installed_is_reported_as_json(no_browser):
    no_browser["text"] = _MISSING
    result = CliRunner().invoke(browser_commands.app, ["open", "--json", "github.com"])
    answer = json.loads(result.stdout)
    assert result.exit_code == 1 and answer["success"] is False
    assert answer["failed_at"] == "browser_not_installed"
    assert answer["install"] == "psamvault browser install"
    assert answer["install"] in answer["hint"]


def test_another_launch_failure_gives_its_first_line(no_browser):
    no_browser["text"] = "Missing X server\nlong log"
    result = CliRunner().invoke(browser_commands.app, ["open", "--json", "github.com"])
    answer = json.loads(result.stdout)
    assert answer["install"] is None
    assert answer["hint"].startswith("The browser could not start: ")
    assert "Missing X server" in answer["hint"]


def test_the_terminal_gets_a_sentence_and_no_traceback(no_browser):
    no_browser["text"] = _MISSING
    result = CliRunner().invoke(browser_commands.app, ["open", "github.com"])
    assert result.exit_code == 1
    assert "not installed yet" in result.output and "Traceback" not in result.output


def test_the_install_command_is_the_short_one():
    assert browser_commands.install_command() == "psamvault browser install"


def test_browser_install_command_runs_the_installer(monkeypatch):
    seen = []
    monkeypatch.setattr(browser_commands.browser_launch, "install", lambda: seen.append("installed") or 0)
    result = CliRunner().invoke(browser_commands.app, ["install"])
    assert result.exit_code == 0
    assert seen == ["installed"]


def test_open_passes_the_browser_choice_to_the_launcher(window, monkeypatch):
    seen = {}

    async def launch(playwright, **kwargs):
        seen.update(kwargs)
        return MagicMock(contexts=[]), "msedge"

    monkeypatch.setattr(browser_commands.browser_launch, "launch", launch)
    window(success=True)
    result = CliRunner().invoke(browser_commands.app, ["open", "--browser", "msedge", "--json", "github.com"])
    assert result.exit_code == 0
    assert seen["choice"] == "msedge"


@pytest.fixture
def window(monkeypatch):
    """``open`` with a browser whose window the person closes right away."""
    browser = MagicMock(close=AsyncMock())
    browser.contexts = [MagicMock(pages=[])]
    _use_playwright(monkeypatch, AsyncMock(return_value=browser))
    flow = MagicMock(finish=AsyncMock(return_value=True))
    monkeypatch.setattr(browser_commands.login_flow, "finish_by_hand", flow.finish)

    def answer(**more):
        result = build_result(site="github.com", steps=[], **more)
        monkeypatch.setattr(browser_commands.login_flow, "run_login_flow", AsyncMock(return_value=result))
        return flow

    return answer


def test_open_says_that_it_signed_in(window):
    window(success=True)
    result = CliRunner().invoke(browser_commands.app, ["open", "github.com"])
    assert result.exit_code == 0 and "Successfully logged into github.com." in result.output


def test_open_gives_what_the_site_said(window):
    window(success=False, failed_at="login_rejected", hint="Not accepted.", error_text="Wrong password.")
    result = CliRunner().invoke(browser_commands.app, ["open", "github.com"])
    assert result.exit_code == 1
    assert "Not accepted." in result.output and "The site says: Wrong password." in result.output


def test_open_waits_for_a_code_and_then_counts_as_signed_in(window):
    flow = window(success=False, code_needed=True, hint="Enter the code.")
    result = CliRunner().invoke(browser_commands.app, ["open", "github.com"])
    assert result.exit_code == 0 and "Enter the code." in result.output
    flow.finish.assert_awaited_once()


def test_open_without_a_window_does_not_wait_for_one(window):
    flow = window(success=False, code_needed=True, hint="Enter the code.")
    result = CliRunner().invoke(browser_commands.app, ["open", "--headless", "--json", "github.com"])
    assert result.exit_code == 1 and json.loads(result.stdout)["code_needed"] is True
    flow.finish.assert_not_awaited()
