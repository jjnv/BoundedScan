from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from app.config import settings


@dataclass(frozen=True)
class ToolResult:
    tool: str
    available: bool
    return_code: int
    stdout: str
    stderr: str
    stopped_reason: str | None = None


class SafeToolRunner:
    def __init__(self, timeout_seconds: int | None = None, output_limit: int | None = None) -> None:
        self.timeout_seconds = timeout_seconds or settings.scanner_tool_timeout_seconds
        self.output_limit = output_limit or settings.scanner_output_limit_bytes

    def run(
        self,
        tool: str,
        args: list[str],
        *,
        input_text: str = "",
        cancelled: Callable[[], bool] | None = None,
    ) -> ToolResult:
        executable = shutil.which(tool)
        if executable is None:
            return ToolResult(tool=tool, available=False, return_code=127, stdout="", stderr="tool not installed")
        command = [executable, *args]
        popen_kwargs: dict = {"shell": False}
        if os.name == "nt":
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        else:
            popen_kwargs["start_new_session"] = True
        with tempfile.TemporaryFile() as stdout_file, tempfile.TemporaryFile() as stderr_file:
            process = subprocess.Popen(
                command,
                stdin=subprocess.PIPE,
                stdout=stdout_file,
                stderr=stderr_file,
                text=True,
                **popen_kwargs,
            )
            if process.stdin:
                try:
                    process.stdin.write(input_text)
                except BrokenPipeError:
                    pass
                finally:
                    process.stdin.close()
            deadline = time.monotonic() + self.timeout_seconds
            stopped_reason: str | None = None
            while process.poll() is None:
                if cancelled and cancelled():
                    stopped_reason = "campaign cancelled"
                    self._terminate(process)
                    break
                if time.monotonic() >= deadline:
                    stopped_reason = "tool timeout"
                    self._terminate(process)
                    break
                time.sleep(0.2)
            return_code = process.wait(timeout=5)
            stdout_file.seek(0)
            stderr_file.seek(0)
            stdout = stdout_file.read(self.output_limit).decode("utf-8", errors="replace")
            stderr = stderr_file.read(min(self.output_limit, 100_000)).decode("utf-8", errors="replace")
            if stdout_file.read(1):
                stopped_reason = stopped_reason or "output limit reached"
            return ToolResult(
                tool=tool,
                available=True,
                return_code=return_code,
                stdout=stdout,
                stderr=stderr,
                stopped_reason=stopped_reason,
            )

    @staticmethod
    def _terminate(process: subprocess.Popen) -> None:
        try:
            if os.name == "nt":
                process.send_signal(signal.CTRL_BREAK_EVENT)
            else:
                os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=3)
        except Exception:
            process.kill()


def json_lines(text: str) -> list[dict]:
    items: list[dict] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(value, dict):
            items.append(value)
    return items


def discover_subdomains(domain: str, runner: SafeToolRunner, cancelled: Callable[[], bool]) -> tuple[list[str], ToolResult]:
    result = runner.run("subfinder", ["-d", domain, "-silent", "-json"], cancelled=cancelled)
    discovered: list[str] = []
    for item in json_lines(result.stdout):
        host = item.get("host") or item.get("input")
        if isinstance(host, str):
            discovered.append(host.strip().lower())
    if not discovered and result.stdout:
        discovered.extend(line.strip().lower() for line in result.stdout.splitlines() if line.strip() and not line.startswith("{"))
    return sorted(set(discovered)), result


def probe_endpoints(targets: list[str], rate_limit: int, runner: SafeToolRunner, cancelled: Callable[[], bool]) -> tuple[list[dict], ToolResult]:
    result = runner.run(
        "httpx",
        ["-silent", "-json", "-status-code", "-title", "-tech-detect", "-tls-probe", "-rl", str(rate_limit)],
        input_text="\n".join(targets) + "\n",
        cancelled=cancelled,
    )
    return json_lines(result.stdout), result


def crawl_endpoint(url: str, depth: int, rate_limit: int, runner: SafeToolRunner, cancelled: Callable[[], bool]) -> tuple[list[str], ToolResult]:
    result = runner.run(
        "katana",
        ["-u", url, "-silent", "-jsonl", "-d", str(depth), "-rl", str(rate_limit), "-fs", "fqdn"],
        cancelled=cancelled,
    )
    urls: list[str] = []
    for item in json_lines(result.stdout):
        candidate = item.get("request", {}).get("endpoint") if isinstance(item.get("request"), dict) else item.get("url")
        if isinstance(candidate, str):
            urls.append(candidate)
    return list(dict.fromkeys(urls)), result


def run_nuclei(urls: list[str], rate_limit: int, runner: SafeToolRunner, cancelled: Callable[[], bool]) -> tuple[list[dict], ToolResult]:
    templates = Path(settings.nuclei_templates_dir)
    if not templates.exists():
        return [], ToolResult("nuclei", False, 127, "", "approved templates directory not found")
    result = runner.run(
        "nuclei",
        [
            "-silent",
            "-jsonl",
            "-t",
            str(templates),
            "-rl",
            str(rate_limit),
            "-etags",
            "dos,fuzz,bruteforce,headless,code,file,network",
        ],
        input_text="\n".join(urls) + "\n",
        cancelled=cancelled,
    )
    return json_lines(result.stdout), result
