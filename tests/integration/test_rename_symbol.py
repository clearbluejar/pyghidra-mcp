"""Integration tests for the rename_symbol tool."""

import json
import os
import re
import subprocess
import sys
import tempfile

import pytest
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client

SOURCE = """
int global_data = 42;

__attribute__((noinline)) int function_one(int count) {
    return count + global_data;
}

#if defined(WITH_ALIAS) && defined(__ELF__)
/* A second symbol at function_one's address, so it holds a function and a label. */
extern int function_one_alias(int) __attribute__((alias("function_one")));
#endif

int main(void) {
    return function_one(3);
}
"""


def _payload(result) -> dict:
    text = result.content[0].text
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pytest.fail(f"Tool returned an error: {text}")


async def _resolve_binary_name(session: ClientSession) -> str:
    programs = _payload(await session.call_tool("list_project_binaries", {})).get("programs") or []
    if len(programs) != 1:
        raise AssertionError(f"Expected exactly one imported binary, got {programs}")
    return programs[0]["name"]


async def _decompile(session: ClientSession, binary_name: str, function: str) -> str:
    result = await session.call_tool(
        "decompile_function", {"binary_name": binary_name, "name_or_address": function}
    )
    return _payload(result)["code"]


async def _rename(session: ClientSession, binary_name: str, target: str, new_name: str) -> dict:
    result = await session.call_tool(
        "rename_symbol",
        {"binary_name": binary_name, "name_or_address": target, "new_name": new_name},
    )
    return _payload(result)


def _build(strip_global: bool):
    with tempfile.NamedTemporaryFile(mode="w", suffix=".c", delete=False) as f:
        f.write(SOURCE)
        c_file = f.name
    bin_file = c_file.replace(".c", "")

    if strip_global:
        # No -g: DWARF would let Ghidra recover the name we strip below.
        subprocess.run(["gcc", "-O0", "-o", bin_file, c_file], check=True)
        # Dropping the symtab entry leaves the global as an unnamed DAT_ label.
        subprocess.run(["strip", "--strip-symbol=global_data", bin_file], check=True)
    else:
        # Only this build gets the alias: without debug info Ghidra may name the
        # function after the alias, and the DAT_ tests look it up as function_one.
        subprocess.run(["gcc", "-g", "-O0", "-DWITH_ALIAS", "-o", bin_file, c_file], check=True)

    return c_file, bin_file


def _server_params(binary, ghidra_env, project_root, name) -> StdioServerParameters:
    return StdioServerParameters(
        command=sys.executable,
        args=[
            "-m",
            "pyghidra_mcp",
            "--project-path",
            str(project_root / name),
            "--project-name",
            f"{name}_project",
            "--wait-for-analysis",
            binary,
        ],
        env=ghidra_env,
    )


@pytest.fixture(scope="module")
def symbol_test_binary():
    c_file, bin_file = _build(strip_global=False)
    yield bin_file
    os.unlink(c_file)
    os.unlink(bin_file)


@pytest.fixture(scope="module")
def dat_test_binary():
    c_file, bin_file = _build(strip_global=True)
    yield bin_file
    os.unlink(c_file)
    os.unlink(bin_file)


@pytest.fixture(scope="module")
def symbol_server_params(symbol_test_binary, ghidra_env, isolated_project_root):
    return _server_params(
        symbol_test_binary, ghidra_env, isolated_project_root, "symbol_server_params"
    )


@pytest.fixture(scope="module")
def dat_server_params(dat_test_binary, ghidra_env, isolated_project_root):
    return _server_params(dat_test_binary, ghidra_env, isolated_project_root, "dat_server_params")


@pytest.fixture(scope="module")
def custom_server_params(dat_test_binary, ghidra_env, isolated_project_root):
    # A separate project, so renames saved by the DAT_ test don't carry over.
    return _server_params(
        dat_test_binary, ghidra_env, isolated_project_root, "custom_server_params"
    )


@pytest.mark.asyncio
async def test_rename_symbol_by_name(symbol_server_params, func_prefix):
    original_name = f"{func_prefix}global_data"
    new_name = f"{original_name}_renamed"

    async with stdio_client(symbol_server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            binary_name = await _resolve_binary_name(session)

            renamed = await _rename(session, binary_name, original_name, new_name)
            assert renamed["old_name"] == original_name
            assert renamed["new_name"] == new_name

            search = await session.call_tool(
                "search_symbols_by_name",
                {"binary_name": binary_name, "query": new_name, "functions_only": False},
            )
            symbols = _payload(search).get("symbols") or []
            assert any(s.get("name") == new_name for s in symbols), "Renamed symbol not found"

            restored = await _rename(session, binary_name, new_name, original_name)
            assert restored["old_name"] == new_name
            assert restored["new_name"] == original_name


@pytest.mark.asyncio
async def test_rename_symbol_renames_function_by_name(symbol_server_params, func_prefix):
    original_name = f"{func_prefix}function_one"
    new_name = f"{original_name}_renamed"
    caller = f"{func_prefix}main"

    async with stdio_client(symbol_server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            binary_name = await _resolve_binary_name(session)

            renamed = await _rename(session, binary_name, original_name, new_name)
            assert renamed["old_name"] == original_name
            assert renamed["new_name"] == new_name

            # It is the function that was renamed: callers and decompilation see it.
            assert new_name in await _decompile(session, binary_name, caller)
            assert new_name in await _decompile(session, binary_name, new_name)

            restored = await _rename(session, binary_name, new_name, original_name)
            assert restored["old_name"] == new_name


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform == "darwin", reason="alias attribute needs ELF")
async def test_rename_symbol_address_with_function_and_label(symbol_server_params):
    caller = "main"

    async with stdio_client(symbol_server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            binary_name = await _resolve_binary_name(session)

            search = await session.call_tool(
                "search_symbols_by_name",
                {
                    "binary_name": binary_name,
                    "query": "function_one_alias",
                    "functions_only": False,
                },
            )
            symbols = _payload(search).get("symbols") or []
            alias = next((s for s in symbols if s.get("name") == "function_one_alias"), None)
            assert alias, f"Expected the alias label in {symbols}"
            address = alias["address"]

            # The address holds function_one and the alias label: the function is renamed.
            renamed = await _rename(session, binary_name, address, "function_one_by_addr")
            assert renamed["old_name"] == "function_one"
            after = await _decompile(session, binary_name, caller)
            assert "function_one_by_addr" in after

            # The alias label kept its name and can still be renamed by it.
            label = await _rename(session, binary_name, "function_one_alias", "alias_renamed")
            assert label["old_name"] == "function_one_alias"
            assert label["address"] == renamed["address"]

            await _rename(session, binary_name, "function_one_by_addr", "function_one")
            await _rename(session, binary_name, "alias_renamed", "function_one_alias")


async def _find_dat_label(session: ClientSession, binary_name: str, function: str):
    """The DAT_ label referenced by ``function`` and its address, from decompiler output."""
    code = await _decompile(session, binary_name, function)
    match = re.search(r"DAT_([0-9a-fA-F]+)", code)
    assert match, f"Expected a DAT_ reference in {function}:\n{code}"
    return match.group(0), match.group(1)


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform == "darwin", reason="strip --strip-symbol is GNU binutils only")
async def test_rename_symbol_dat_label_by_name(dat_server_params, func_prefix):
    function_name = f"{func_prefix}function_one"

    async with stdio_client(dat_server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            binary_name = await _resolve_binary_name(session)
            dat_name, address = await _find_dat_label(session, binary_name, function_name)

            # The default DAT_ name resolves through the address it encodes.
            renamed = await _rename(session, binary_name, dat_name, "renamed_global")
            assert renamed["old_name"] == dat_name
            assert renamed["new_name"] == "renamed_global"
            assert renamed["address"].lower() == address.lower()

            # Decompiler output must reflect the rename, not the old DAT_ name.
            after = await _decompile(session, binary_name, function_name)
            assert "renamed_global" in after
            assert dat_name not in after

            # The old default name no longer refers to the renamed label.
            stale = await session.call_tool(
                "rename_symbol",
                {"binary_name": binary_name, "name_or_address": dat_name, "new_name": "x"},
            )
            assert stale.model_dump(by_alias=True)["isError"] is True
            assert "not found" in stale.content[0].text


@pytest.mark.asyncio
@pytest.mark.skipif(sys.platform == "darwin", reason="strip --strip-symbol is GNU binutils only")
async def test_rename_symbol_custom_name_after_dat_rename(custom_server_params, func_prefix):
    function_name = f"{func_prefix}function_one"

    async with stdio_client(custom_server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()
            binary_name = await _resolve_binary_name(session)
            dat_name, address = await _find_dat_label(session, binary_name, function_name)

            # Start from the address so this test doesn't depend on DAT_ name lookup.
            first = await _rename(session, binary_name, address, "custom_global")
            assert first["old_name"] == dat_name

            # The label is now a stored symbol with a custom name: rename it by that name.
            second = await _rename(session, binary_name, "custom_global", "custom_global_2")
            assert second["old_name"] == "custom_global"
            assert second["new_name"] == "custom_global_2"
            assert second["address"].lower() == address.lower()

            # And by address once more.
            third = await _rename(session, binary_name, address, "custom_global_3")
            assert third["old_name"] == "custom_global_2"

            after = await _decompile(session, binary_name, function_name)
            assert "custom_global_3" in after
            assert "custom_global_2" not in after
