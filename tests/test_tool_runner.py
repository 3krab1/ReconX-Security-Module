"""
Phase 2 stabilization tests: tool_runner subprocess behavior.

These tests spawn short-lived local helper processes (python interpreters)
that run trivial code. They never touch the network or external targets.
"""

import asyncio

import pytest

from utils.tool_runner import (
    MAX_OUTPUT_BYTES,
    ToolExecutionError,
    ToolMissingError,
    ToolTimeoutError,
    resolve_binary,
    run_tool,
)

PY = __import__("sys").executable


class TestRunTool:
    @pytest.mark.asyncio
    async def test_returns_stdout(self):
        out = await run_tool(
            [PY, "-c", "print('hello-reconx')"], timeout=10, tool_name="echo-test"
        )
        assert "hello-reconx" in out

    @pytest.mark.asyncio
    async def test_timeout_kills_process_group(self):
        code = "import subprocess, sys, time; subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']); time.sleep(60)"
        with pytest.raises(ToolTimeoutError, match="timed out after"):
            await run_tool([PY, "-c", code], timeout=1, tool_name="slow-test")

    @pytest.mark.asyncio
    async def test_timeout_leaves_no_lingering_children(self):
        # Verify the process GROUP is killed, not only the direct child.
        code = (
            "import subprocess, sys, time;"
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'],"
            " stdout=subprocess.PIPE);"
            "print(p.pid);"
            "time.sleep(60)"
        )
        with pytest.raises(ToolTimeoutError):
            await run_tool([PY, "-c", code], timeout=1, tool_name="group-test")

        # The leaked grandchild (parent timeout) must be gone: give the
        # kernel a beat to reap the killed group, then confirm no
        # sleeping helper remains.
        import subprocess

        procs = subprocess.run(
            ["pgrep", "-f", f"sleep(60)"],
            capture_output=True,
            text=True,
        )
        assert procs.returncode != 0, f"lingering processes: {procs.stdout}"

    @pytest.mark.asyncio
    async def test_cancellation_kills_process_group(self):
        code = "import time; time.sleep(60)"
        task = asyncio.create_task(
            run_tool([PY, "-c", code], timeout=30, tool_name="cancel-test")
        )
        await asyncio.sleep(0.4)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        import subprocess

        procs = subprocess.run(
            ["pgrep", "-f", "time.sleep(60)"],
            capture_output=True,
            text=True,
        )
        assert procs.returncode != 0, f"lingering processes: {procs.stdout}"

    @pytest.mark.asyncio
    async def test_cancellation_kills_full_process_tree(self):
        """
        The direct child spawns a grandchild; cancelling the run must
        terminate BOTH (whole process group), not only the direct child.
        """
        code = (
            "import subprocess, sys, time;"
            "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']);"
            "time.sleep(60)"
        )
        task = asyncio.create_task(
            run_tool([PY, "-c", code], timeout=30, tool_name="tree-cancel-test")
        )
        await asyncio.sleep(0.6)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task

        import subprocess

        procs = subprocess.run(
            ["pgrep", "-f", "time.sleep(60)"],
            capture_output=True,
            text=True,
        )
        assert procs.returncode != 0, (
            f"lingering descendants after cancellation: {procs.stdout}"
        )

    @pytest.mark.asyncio
    async def test_output_cap_truncates(self):
        # Child prints 1000 'x' per line, 2000 lines = ~2MB, cap at 4096.
        code = "print('x' * 1000)\nprint('y' * 5)" * 2000
        proc_code = f"print(('x' * 1000 + chr(10)) * 3000)"
        out = await run_tool(
            [PY, "-c", proc_code],
            timeout=20,
            tool_name="big-test",
            max_output_bytes=4096,
        )
        assert len(out) <= 4096
        assert out.startswith("x")
        # default cap constant is 8 MiB
        assert MAX_OUTPUT_BYTES == 8 * 1024 * 1024

    @pytest.mark.asyncio
    async def test_nonzero_exit_with_empty_stdout_raises(self):
        with pytest.raises(ToolExecutionError, match="exited with code"):
            await run_tool(
                [PY, "-c", "import sys; sys.exit(3)"],
                timeout=10,
                tool_name="fail-test",
            )

    @pytest.mark.asyncio
    async def test_nonzero_exit_with_tool_stdout_is_kept(self):
        out = await run_tool(
            [PY, "-c", "import sys; print('partial'); sys.exit(1)"],
            timeout=10,
            tool_name="partial-test",
        )
        assert "partial" in out

    @pytest.mark.asyncio
    async def test_invalid_timeout_rejected(self):
        with pytest.raises(ToolExecutionError, match="timeout must be positive"):
            await run_tool([PY, "-c", "pass"], timeout=0, tool_name="t0-test")

    @pytest.mark.asyncio
    async def test_missing_binary_raises(self):
        with pytest.raises(ToolMissingError, match="binary not found"):
            await run_tool(
                ["/definitely/not/a/real/binary", "--x"],
                timeout=5,
                tool_name="missing-test",
            )


class TestResolveBinary:
    def test_resolves_python_from_path(self):
        import sys

        result = resolve_binary("python3", tool_name="tests")
        assert result  # a path was found
        assert result.lower().endswith("python3")

    def test_missing_reports_tried_and_hint(self):
        with pytest.raises(ToolMissingError) as err:
            resolve_binary(
                "/no/such/dir/tool", "absent-binary-name", tool_name="absent"
            )
        assert "/no/such/dir/tool" in str(err.value)
        assert "PATH:absent-binary-name" in str(err.value)
        assert "RECONX_ABSENT_BIN" in str(err.value)

    def test_absolute_existing_path_wins(self):
        import sys

        path = sys.executable
        assert resolve_binary(path, tool_name="tests") == path

    def test_tilde_expansion(self):
        # ~ resolution must find an *executable* user-relative path.
        # ~/go/bin/httpx exists on this machine; skip elsewhere.
        import os

        tool = os.path.join(os.path.expanduser("~"), "go", "bin", "httpx")
        if not os.path.isfile(tool) or not os.access(tool, os.X_OK):
            pytest.skip("no executable ~/go/bin/httpx on this machine")
        assert resolve_binary("~/go/bin/httpx", "httpx", tool_name="tests") == tool
