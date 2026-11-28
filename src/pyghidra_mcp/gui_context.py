import concurrent.futures
import json
import logging
import threading
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pyghidra_mcp.context import ProgramInfo
from pyghidra_mcp.decompiler_pool import DecompilerPool
from pyghidra_mcp.import_detection import is_ghidra_importable
from pyghidra_mcp.import_planning import ImportCandidate, build_import_plan
from pyghidra_mcp.indexing_mixin import IndexingMixin
from pyghidra_mcp.models import (
    ImportRequestResult,
    ProgramInfo as ProgramInfoModel,
    SkippedImport as SkippedImportModel,
)
from pyghidra_mcp.project_spec import ProjectSpec

logger = logging.getLogger(__name__)


def _run_on_swing(fn, *args, **kwargs):
    import jpype
    from ghidra.util import Swing
    from java.lang import Runnable  # type: ignore

    result_box: list[Any] = [None]
    exc_box: list[BaseException | None] = [None]

    def runnable():
        try:
            result_box[0] = fn(*args, **kwargs)
        except BaseException as e:
            exc_box[0] = e

    Swing.runNow(jpype.JProxy(Runnable, dict={"run": runnable}))
    if exc_box[0] is not None:
        raise exc_box[0]
    return result_box[0]


def _open_gui_project(front_end_tool, project_spec):
    from ghidra.framework.main import AppInfo
    from ghidra.framework.model import ProjectLocator

    active_project = AppInfo.getActiveProject()
    if active_project is not None:
        return active_project

    project_spec.project_directory.mkdir(exist_ok=True, parents=True)
    project_manager = front_end_tool.getProjectManager()
    locator = ProjectLocator(
        str(project_spec.project_directory.absolute()),
        project_spec.project_name,
    )
    if locator.exists():
        opened_project = project_manager.openProject(locator, True, False)
    else:
        opened_project = project_manager.createProject(locator, None, True)
    front_end_tool.setActiveProject(opened_project)
    return opened_project


class GuiPyGhidraContext(IndexingMixin):
    """MCP context backed by the active in-process Ghidra GUI project.

    The GUI owns the project and Program lifecycle. This context owns only MCP-side
    helpers such as DecompInterface instances and Python references.
    """

    def __init__(
        self,
        project_spec: ProjectSpec,
        *,
        pyghidra_mcp_dir: Path | None = None,
        readiness_timeout: float = 240.0,
        readiness_interval: float = 0.2,
    ):
        self.project_spec = project_spec
        self.project_name = project_spec.project_name
        self.project_path = project_spec.project_directory
        self.pyghidra_mcp_dir = pyghidra_mcp_dir or project_spec.pyghidra_mcp_dir
        self.programs: dict[str, ProgramInfo] = {}
        self._programs_lock = threading.RLock()
        self.import_executor = concurrent.futures.ThreadPoolExecutor(max_workers=1)
        self._init_indexing_state(self.pyghidra_mcp_dir, threaded=True)

        self.project = self.wait_for_gui_ready(
            project_spec,
            timeout=readiness_timeout,
            interval=readiness_interval,
        )
        self.refresh_programs()

    @staticmethod
    def wait_for_gui_ready(
        project_spec: ProjectSpec,
        timeout: float = 30.0,
        interval: float = 0.2,
    ):
        """Wait until Ghidra has an active project, opening the requested one if needed."""
        from ghidra.framework.main import AppInfo

        deadline = time.time() + timeout
        attempted_open = False
        while time.time() < deadline:
            try:
                project = AppInfo.getActiveProject()
            except Exception:
                project = None
            if project is not None:
                return project

            try:
                front_end_tool = AppInfo.getFrontEndTool()
            except Exception:
                front_end_tool = None
            if front_end_tool is not None and not attempted_open:
                attempted_open = True

                try:
                    project = _run_on_swing(
                        _open_gui_project,
                        front_end_tool,
                        project_spec,
                    )
                except Exception:
                    logger.exception(
                        "Failed to explicitly open GUI project %s; continuing to wait.",
                        project_spec.gpr_path,
                    )
                else:
                    if project is not None:
                        return project
            time.sleep(interval)

        raise RuntimeError(
            f"Timed out waiting for Ghidra GUI active project: {project_spec.gpr_path}"
        )

    def refresh_programs(self) -> None:
        active: dict[str, Any] = {}
        for program_manager in self._get_program_managers():
            for program in program_manager.getAllOpenPrograms():
                domain_file = program.getDomainFile()
                key = domain_file.getPathname() if domain_file else program.getName()
                active[str(key)] = program

        with self._programs_lock:
            stale_keys = set(self.programs) - set(active)
            for key in stale_keys:
                self._dispose_decompiler(self.programs[key])
                del self.programs[key]

            for key, program in active.items():
                if key not in self.programs:
                    self.programs[key] = self._init_program_info(program)
                    continue

                program_info = self.programs[key]
                if program_info.program != program:
                    self._dispose_decompiler(program_info)
                    self.programs[key] = self._init_program_info(program)
                    continue

                self._sync_program_info(program_info, program)

    def list_binaries(self) -> list[str]:
        return [df.getPathname() for df in self.list_binary_domain_files()]

    def list_binary_domain_files(self) -> list[Any]:
        return self._list_folder_domain_files(self.project.getProjectData().getRootFolder())

    def list_open_programs(self) -> list[dict[str, Any]]:
        self.refresh_programs()
        program_manager = self._get_primary_program_manager(required=False)
        current_program = program_manager.getCurrentProgram() if program_manager else None

        with self._programs_lock:
            results = []
            for path, program_info in self.programs.items():
                results.append(
                    {
                        "name": program_info.name,
                        "path": path,
                        "current": program_info.program == current_program,
                        "analysis_complete": program_info.analysis_complete,
                    }
                )
            return results

    def open_program_in_gui(
        self,
        binary_name: str,
        *,
        current: bool = False,
        new_window: bool = True,
    ) -> dict[str, Any]:
        from ghidra.app.services import ProgramManager
        from java.util import List  # type: ignore

        domain_file = self._find_domain_file(binary_name)
        expected_path = str(domain_file.getPathname())

        existing_program = self._get_open_program_info(expected_path)
        if existing_program is not None:
            tool = self._find_tool_for_program(existing_program.program)
            program_manager = tool.getService(ProgramManager)
            if program_manager is None:
                raise RuntimeError("No ProgramManager is available for the open program.")

            state = ProgramManager.OPEN_CURRENT if current else ProgramManager.OPEN_VISIBLE

            def show_existing_program():
                tool.setVisible(True)
                program_manager.openProgram(existing_program.program, state)

            self.run_on_swing(show_existing_program)
        else:
            prepared_program = self._prepare_domain_file_for_gui_open(domain_file)
            primary_tool = self._get_primary_program_manager_tool(required=False)
            program_manager = (
                primary_tool.getService(ProgramManager) if primary_tool is not None else None
            )
            try:
                if new_window or program_manager is None or not self._tool_is_visible(primary_tool):
                    self.project.getToolServices().launchDefaultTool(List.of(domain_file))
                else:
                    state = ProgramManager.OPEN_CURRENT if current else ProgramManager.OPEN_VISIBLE

                    def open_program():
                        program_manager.openProgram(
                            domain_file,
                            domain_file.DEFAULT_VERSION,
                            state,
                        )

                    self.run_on_swing(open_program)
            finally:
                self._release_prepared_program(prepared_program)

        deadline = time.time() + 10
        while time.time() < deadline:
            self.refresh_programs()
            with self._programs_lock:
                program_info = self.programs.get(expected_path)
                if program_info is not None:
                    tool = self._find_tool_for_program(program_info.program)
                    live_program_manager = tool.getService(ProgramManager)
                    self._start_gui_analysis_if_needed(program_info.program)
                    self.schedule_indexing(expected_path)
                    return {
                        "name": program_info.name,
                        "path": expected_path,
                        "current": current
                        or (
                            live_program_manager is not None
                            and program_info.program == live_program_manager.getCurrentProgram()
                        ),
                        "analysis_complete": program_info.analysis_complete,
                    }
            time.sleep(0.1)

        raise RuntimeError(f"Timed out waiting for GUI to open program {expected_path}")

    def set_current_program(self, binary_name: str) -> dict[str, Any]:
        return self.open_program_in_gui(binary_name, current=True, new_window=False)

    def _get_open_program_info(self, path: str) -> ProgramInfo | None:
        self.refresh_programs()
        with self._programs_lock:
            return self.programs.get(path)

    def _get_active_tool_for_gui(self, current_program):
        tool = None
        if current_program:
            try:
                tool = self._find_tool_for_program(current_program)
            except Exception as e:
                logger.debug("Could not find tool for active program: %s", e)

        if not tool:
            tools = self.project.getToolServices().getRunningTools()
            if not tools:
                raise RuntimeError("No active Ghidra tools are currently running.")
            tool = tools[0]
        return tool

    def _extract_provider_name(self, tool) -> str | None:
        wm = getattr(tool, "getWindowManager", lambda: None)()
        if wm:
            provider = getattr(wm, "getActiveComponentProvider", lambda: None)()
            if provider:
                return str(provider.getName())
        return None

    def _extract_location_info(self, tool, current_program, result: dict[str, Any]) -> None:
        from ghidra.app.services import CodeViewerService

        cvs = tool.getService(CodeViewerService)
        if not cvs:
            return

        loc = cvs.getCurrentLocation()
        if loc:
            result["active_address"] = str(loc.getAddress())
            result["location_type"] = type(loc).__name__

            if current_program:
                fm = current_program.getFunctionManager()
                func = fm.getFunctionContaining(loc.getAddress())
                if func:
                    result["active_function"] = str(func.getName())

        sel = cvs.getCurrentSelection()
        if sel and not sel.isEmpty():
            result["selection"] = f"{sel.getMinAddress()} - {sel.getMaxAddress()}"

    def get_active_gui_context(self) -> dict[str, Any]:
        def do_get_context() -> dict[str, Any]:
            program_manager = self._get_primary_program_manager(required=False)
            current_program = program_manager.getCurrentProgram() if program_manager else None

            tool = self._get_active_tool_for_gui(current_program)

            result: dict[str, Any] = {}
            if current_program:
                domain_file = current_program.getDomainFile()
                if domain_file:
                    result["active_program"] = str(domain_file.getPathname())
                else:
                    result["active_program"] = str(current_program.getName())

            provider_name = self._extract_provider_name(tool)
            if provider_name:
                result["active_provider"] = provider_name

            self._extract_location_info(tool, current_program, result)

            return result

        return self.run_on_swing(do_get_context)

    def _get_active_tool_for_gui(self, current_program):
        tool = None
        if current_program:
            try:
                tool = self._find_tool_for_program(current_program)
            except Exception as e:
                logger.debug("Could not find tool for active program: %s", e)

        if not tool:
            tools = self.project.getToolServices().getRunningTools()
            if not tools:
                raise RuntimeError("No active Ghidra tools are currently running.")
            tool = tools[0]
        return tool

    def _extract_provider_name(self, tool) -> str | None:
        wm = getattr(tool, "getWindowManager", lambda: None)()
        if wm:
            provider = getattr(wm, "getActiveComponentProvider", lambda: None)()
            if provider:
                return str(provider.getName())
        return None

    def _extract_location_info(self, tool, current_program, result: dict[str, Any]) -> None:
        from ghidra.app.services import CodeViewerService

        cvs = tool.getService(CodeViewerService)
        if not cvs:
            return

        loc = cvs.getCurrentLocation()
        if loc:
            result["active_address"] = str(loc.getAddress())
            result["location_type"] = type(loc).__name__

            if current_program:
                fm = current_program.getFunctionManager()
                func = fm.getFunctionContaining(loc.getAddress())
                if func:
                    result["active_function"] = str(func.getName())

        sel = cvs.getCurrentSelection()
        if sel and not sel.isEmpty():
            result["selection"] = f"{sel.getMinAddress()} - {sel.getMaxAddress()}"

    def get_active_gui_context(self) -> dict[str, Any]:
        def do_get_context() -> dict[str, Any]:
            program_manager = self._get_primary_program_manager(required=False)
            current_program = program_manager.getCurrentProgram() if program_manager else None

            tool = self._get_active_tool_for_gui(current_program)

            result: dict[str, Any] = {}
            if current_program:
                domain_file = current_program.getDomainFile()
                if domain_file:
                    result["active_program"] = str(domain_file.getPathname())
                else:
                    result["active_program"] = str(current_program.getName())

            provider_name = self._extract_provider_name(tool)
            if provider_name:
                result["active_provider"] = provider_name

            self._extract_location_info(tool, current_program, result)

            return result

        return self.run_on_swing(do_get_context)

    def run_on_swing(self, fn, *args, **kwargs):
        return _run_on_swing(fn, *args, **kwargs)

    def goto(self, binary_name: str, target: str, target_type: str) -> dict[str, Any]:
        normalized_type = target_type.lower()
        program_info = self._resolve_program_info(binary_name)

        if normalized_type == "function":
            from pyghidra_mcp.tools import GhidraTools

            function = GhidraTools(program_info).find_function(target)
            address_obj = function.getEntryPoint()
        elif normalized_type == "address":
            address_obj = self._parse_address(program_info.program, target)
        else:
            raise ValueError(
                f"Invalid target_type '{target_type}'. Expected one of: ['address', 'function']"
            )

        tool = self._find_tool_for_program(program_info.program)

        from ghidra.app.services import GoToService

        service = tool.getService(GoToService)
        if service is None:
            raise RuntimeError("No GoToService is available in the active Ghidra tool.")

        def do_goto():
            return bool(service.goTo(address_obj, program_info.program))

        success = bool(self.run_on_swing(do_goto))
        return {
            "binary_name": binary_name,
            "address": str(address_obj),
            "success": success,
        }

    def _get_program_managers(self) -> list[Any]:
        from ghidra.app.services import ProgramManager

        program_managers = []
        for tool in self.project.getToolServices().getRunningTools():
            program_manager = tool.getService(ProgramManager)
            if program_manager is not None:
                program_managers.append(program_manager)
        return program_managers

    def _get_primary_program_manager(self, *, required: bool = True):
        primary_tool = self._get_primary_program_manager_tool(required=required)
        if primary_tool is not None:
            from ghidra.app.services import ProgramManager

            return primary_tool.getService(ProgramManager)
        return None

    def _get_primary_program_manager_tool(self, *, required: bool = True):
        from ghidra.app.services import ProgramManager

        for tool in self.project.getToolServices().getRunningTools():
            program_manager = tool.getService(ProgramManager)
            if program_manager is not None:
                return tool
        if required:
            raise RuntimeError("No Ghidra tool with ProgramManager is available.")
        return None

    def _find_tool_for_program(self, program):
        from ghidra.app.services import ProgramManager

        fallback_tool = None
        for tool in self.project.getToolServices().getRunningTools():
            program_manager = tool.getService(ProgramManager)
            if program_manager is None:
                continue
            fallback_tool = fallback_tool or tool
            if program in list(program_manager.getAllOpenPrograms()):
                return tool
        if fallback_tool is not None:
            return fallback_tool
        raise RuntimeError("No Ghidra tool with ProgramManager is available.")

    def _tool_is_visible(self, tool) -> bool:
        if tool is None:
            return False

        def is_visible():
            frame = tool.getToolFrame()
            if frame is not None:
                try:
                    if frame.isVisible():
                        return True
                except Exception:
                    pass

            win_mgr = tool.getWindowManager()
            if win_mgr is not None:
                try:
                    return bool(win_mgr.isVisible())
                except Exception:
                    return False

            return False

        return bool(self.run_on_swing(is_visible))

    def _find_domain_file(self, binary_name: str):
        matches = []
        for domain_file in self.list_binary_domain_files():
            path = str(domain_file.getPathname())
            name = str(domain_file.getName())
            if binary_name in {path, name, Path(path).name}:
                matches.append(domain_file)

        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            paths = [str(domain_file.getPathname()) for domain_file in matches]
            raise ValueError(
                f"Binary name '{binary_name}' is ambiguous. Use one of these paths: {paths}"
            )
        raise ValueError(f"Binary {binary_name} not found in project.")

    @staticmethod
    def _parse_address(program, address: str):
        addr_str = address[2:] if address.lower().startswith("0x") else address
        addr = program.getAddressFactory().getAddress(addr_str)
        if addr is None:
            raise ValueError(f"Invalid address: {address}")
        return addr

    @staticmethod
    def _list_folder_domain_files(folder) -> list[Any]:
        def list_folder_domain_files(folder) -> list[Any]:
            files: list[Any] = []
            for subfolder in folder.getFolders():
                files.extend(list_folder_domain_files(subfolder))
            files.extend([f for f in folder.getFiles() if f.getContentType() == "Program"])
            return files

        return list_folder_domain_files(folder)

    def list_program_infos(self) -> list[ProgramInfo]:
        self.refresh_programs()
        with self._programs_lock:
            return list(self.programs.values())

    def list_project_binary_infos(self) -> list[ProgramInfoModel]:
        self.refresh_programs()
        with self._programs_lock:
            live_programs = dict(self.programs)

        program_infos = []
        for domain_file in self.list_binary_domain_files():
            path = str(domain_file.getPathname())
            live_info = live_programs.get(path)
            if live_info is not None:
                program_infos.append(
                    ProgramInfoModel(
                        name=path,
                        file_path=str(live_info.file_path) if live_info.file_path else None,
                        load_time=live_info.load_time,
                        analysis_complete=live_info.analysis_complete,
                        metadata=live_info.metadata,
                        code_indexed=live_info.code_collection is not None,
                        strings_indexed=live_info.strings is not None,
                    )
                )
                continue

            metadata = dict(domain_file.getMetadata() or {})
            executable_location = metadata.get("Executable Location")
            analyzed_value = str(metadata.get("Analyzed", "")).lower()
            program_infos.append(
                ProgramInfoModel(
                    name=path,
                    file_path=executable_location,
                    load_time=None,
                    analysis_complete=analyzed_value == "true",
                    metadata=metadata,
                    code_indexed=False,
                    strings_indexed=False,
                )
            )
        return program_infos

    def get_program_info(self, binary_name: str) -> ProgramInfo:
        program_info = self._resolve_program_info(binary_name)

        if not program_info.analysis_complete:
            raise RuntimeError(
                json.dumps(
                    {
                        "message": f"Analysis incomplete for binary '{binary_name}'.",
                        "binary_name": binary_name,
                        "ghidra_analysis_complete": program_info.ghidra_analysis_complete,
                        "code_indexed": program_info.code_collection is not None,
                        "strings_indexed": program_info.strings is not None,
                        "suggestion": "Wait and try tool call again.",
                    }
                )
            )
        self.schedule_indexing(binary_name)
        return program_info

    def _resolve_program_info(self, binary_name: str) -> ProgramInfo:
        self.refresh_programs()
        with self._programs_lock:
            program_info = self.programs.get(binary_name)
            if program_info is None:
                program_info = self._get_unique_short_name_match(binary_name)

            if program_info is None:
                try:
                    opened_info = self.open_program_in_gui(binary_name)
                except ValueError:
                    raise ValueError(
                        f"Binary {binary_name} not found. "
                         f"Available binaries: {self.list_binaries()}"
                    ) from None
                program_info = self.programs.get(opened_info["path"])
                if program_info is None:
                    # The binary was imported by the user outside our context.
                    raise ValueError(
                        f"Binary {binary_name} not imported by the MCP. Restart pyghidra-mcp."
                    )
        return program_info

    def delete_program(self, program_name: str) -> bool:
        try:
            program_info = self._resolve_program_info(program_name)
            program = program_info.program
            domain_file = program.getDomainFile()
        except ValueError:
            program_info = None
            program = None
            domain_file = self._find_domain_file(program_name)

        for program_manager in self._get_program_managers():
            if program is not None and program in list(program_manager.getAllOpenPrograms()):
                if not bool(program_manager.closeProgram(program, False)):
                    return False

        if program_info is not None:
            self._dispose_decompiler(program_info)

        domain_file.delete()
        self.refresh_programs()
        return True

    def import_binaries(self, binary_paths: Sequence[str | Path]) -> list[str]:
        import_plan = build_import_plan(binary_paths)
        for skipped in import_plan.skipped:
            logger.info("Skipping %s: %s", skipped.path, skipped.reason)

        return self._import_candidates(import_plan.candidates)

    def _import_candidates(self, candidates: list[ImportCandidate]) -> list[str]:
        imported_programs: list[str] = []
        for candidate in candidates:
            imported = self.import_binary(candidate.path, relative_path=candidate.relative_path)
            if isinstance(imported, list):
                imported_programs.extend(imported)
            else:
                imported_programs.append(imported)
        return imported_programs

    def import_binary(
        self, binary_path: str | Path, relative_path: Path | None = None
    ) -> str | list[str]:
        from ghidra.app.util.importer import ProgramLoader
        from ghidra.util.task import TaskMonitor
        from java.io import File  # type: ignore

        from pyghidra_mcp.context import PyGhidraContext

        binary_path = Path(binary_path)
        if binary_path.is_dir():
            return self.import_binaries([binary_path])

        program_name = PyGhidraContext._gen_unique_bin_name(binary_path)
        folder_path = (
            "/" if relative_path is None or str(relative_path) == "." else f"/{relative_path}"
        )
        expected_path = str(Path(folder_path) / program_name)

        try:
            self.open_program_in_gui(expected_path)
            return expected_path
        except ValueError:
            pass

        load_results = None
        try:
            load_results = (
                ProgramLoader.builder()
                .source(File(str(binary_path.absolute())))
                .project(self.project)
                .projectFolderPath(folder_path)
                .name(program_name)
                .monitor(TaskMonitor.DUMMY)
                .load()
            )
            loaded_program = load_results.getPrimaryDomainObject()
            self._mark_program_not_to_ask_to_analyze(loaded_program)
            domain_file = load_results.getPrimary().save(TaskMonitor.DUMMY)
        finally:
            if load_results is not None:
                load_results.close()

        opened = self.open_program_in_gui(str(domain_file.getPathname()))
        return str(opened["path"])

    def import_binary_backgrounded(self, binary_path: str | Path) -> ImportRequestResult:
        binary_path = Path(binary_path)
        if not binary_path.exists():
            raise FileNotFoundError(f"The file {binary_path} cannot be found")

        import_plan = build_import_plan([binary_path])

        if import_plan.candidates:
            future = self.import_executor.submit(self._import_candidates, import_plan.candidates)
            future.add_done_callback(self._import_done_callback)

        queued_paths = [str(candidate.path) for candidate in import_plan.candidates]
        skipped = [
            SkippedImportModel(path=str(skipped.path), reason=skipped.reason)
            for skipped in import_plan.skipped
        ]
        message = (
            f"Queued {len(queued_paths)} import(s) from {binary_path} in the background."
            if queued_paths
            else f"No importable files were queued from {binary_path}."
        )
        return ImportRequestResult(
            requested_path=str(binary_path),
            queued_count=len(queued_paths),
            queued_paths=queued_paths,
            skipped_count=len(skipped),
            skipped=skipped,
            message=message,
        )

    def schedule_startup_indexing(self, *, max_binaries: int | None = None) -> None:
        """Index currently open GUI programs in the background."""
        self.refresh_programs()
        with self._programs_lock:
            program_paths = list(self.programs)
        for binary_name in program_paths:
            self.schedule_indexing(binary_name)

    def close(self, save: bool = True) -> None:
        """Release MCP-owned resources. Does not close the GUI project or programs."""
        logger.info("Releasing MCP-owned resources; the GUI owns saving and closing programs.")
        self.shutdown_executor("import", self.import_executor)
        self.shutdown_indexing()
        with self._programs_lock:
            for program_info in self.programs.values():
                self._dispose_decompiler(program_info)
            self.programs.clear()
        logger.info("MCP resources released.")

    def save(self):
        with self._programs_lock:
            self.project.save()

    @staticmethod
    def _is_binary_file(path: Path) -> bool:
        return is_ghidra_importable(path)

    def _prepare_domain_file_for_gui_open(self, domain_file):
        from ghidra.util.task import TaskMonitor

        consumer = self._get_gui_program_consumer()
        program = domain_file.getOpenedDomainObject(consumer)
        opened_here = program is None
        if opened_here:
            program = domain_file.getDomainObject(consumer, True, False, TaskMonitor.DUMMY)

        try:
            prompt_flag_changed = self._mark_program_not_to_ask_to_analyze(program)
            if opened_here and prompt_flag_changed:
                program.save("pyghidra-mcp: suppress GUI analysis prompt", TaskMonitor.DUMMY)
        except Exception:
            program.release(consumer)
            raise
        return program

    def _release_prepared_program(self, program) -> None:
        program.release(self._get_gui_program_consumer())

    def _get_gui_program_consumer(self):
        consumer = getattr(self, "_gui_program_consumer", None)
        if consumer is None:
            from java.lang import Object  # type: ignore

            consumer = Object()
            self._gui_program_consumer = consumer
        return consumer

    @staticmethod
    def _mark_program_not_to_ask_to_analyze(program) -> bool:
        from ghidra.program.util import GhidraProgramUtilities

        if GhidraProgramUtilities.shouldAskToAnalyze(program):
            GhidraProgramUtilities.markProgramNotToAskToAnalyze(program)
            return True
        return False

    def _start_gui_analysis_if_needed(self, program) -> None:
        from ghidra.app.plugin.core.analysis import AnalysisBackgroundCommand, AutoAnalysisManager
        from ghidra.program.util import GhidraProgramUtilities

        is_analyzed = getattr(GhidraProgramUtilities, "isAnalyzed", None)
        if callable(is_analyzed) and is_analyzed(program):
            return

        self._mark_program_not_to_ask_to_analyze(program)
        analysis_manager = AutoAnalysisManager.getAnalysisManager(program)
        if analysis_manager.isAnalyzing():
            return

        analysis_manager.initializeOptions()
        restrict_set: Any = None
        analysis_manager.reAnalyzeAll(restrict_set)
        tool = self._find_tool_for_program(program)
        tool.executeBackgroundCommand(
            AnalysisBackgroundCommand(analysis_manager, True),
            program,
        )

    @staticmethod
    def _import_done_callback(future: concurrent.futures.Future) -> None:
        try:
            future.result()
            logger.info("GUI background import completed successfully.")
        except Exception:
            logger.error("GUI background import failed.", exc_info=True)

    def _get_unique_short_name_match(self, binary_name: str) -> ProgramInfo | None:
        matches: list[tuple[str, ProgramInfo]] = []
        for full_path, program_info in self.programs.items():
            domain_file = program_info.program.getDomainFile()
            names = {Path(full_path).name, program_info.name}
            if domain_file is not None:
                names.add(str(domain_file.getName()))
            if binary_name in names:
                matches.append((full_path, program_info))

        if len(matches) == 1:
            return matches[0][1]
        if len(matches) > 1:
            paths = [path for path, _program_info in matches]
            raise ValueError(
                f"Binary name '{binary_name}' is ambiguous. Use one of these paths: {paths}"
            )
        return None

    def _lookup_program_info(self, binary_name: str) -> ProgramInfo | None:
        try:
            return self._resolve_program_info(binary_name)
        except ValueError:
            return None

    def _init_program_info(self, program) -> ProgramInfo:
        from ghidra.program.flatapi import FlatProgramAPI

        program_info = ProgramInfo(
            name=program.getName(),
            program=program,
            flat_api=FlatProgramAPI(program),
            decompiler_pool=self._create_decompiler_pool(program),
            metadata={},
            ghidra_analysis_complete=False,
            file_path=None,
            load_time=time.time(),
            code_collection=None,
            strings=None,
        )
        self._sync_program_info(program_info, program)
        return program_info

    def _sync_program_info(self, program_info: ProgramInfo, program) -> None:
        metadata = dict(program.getMetadata())
        executable_location = metadata.get("Executable Location")

        program_info.name = program.getName()
        program_info.program = program
        program_info.metadata = metadata
        program_info.file_path = Path(executable_location) if executable_location else None
        program_info.ghidra_analysis_complete = self._is_program_analysis_complete(program)

    @staticmethod
    def _is_program_analysis_complete(program) -> bool:
        from ghidra.app.plugin.core.analysis import AutoAnalysisManager
        from ghidra.program.util import GhidraProgramUtilities

        try:
            if not bool(GhidraProgramUtilities.isAnalyzed(program)):
                return False
            analysis_manager = AutoAnalysisManager.getAnalysisManager(program)
            return not bool(analysis_manager.isAnalyzing())
        except Exception:
            logger.debug("Could not determine GUI program analysis state", exc_info=True)
            return False

    @staticmethod
    def _setup_decompiler(program):
        from ghidra.app.decompiler import DecompileOptions, DecompInterface

        options = DecompileOptions()
        options.grabFromProgram(program)
        options.setMaxPayloadMBytes(100)

        decompiler = DecompInterface()
        decompiler.setOptions(options)
        decompiler.openProgram(program)
        return decompiler

    @staticmethod
    def _create_decompiler_pool(program) -> DecompilerPool:
        return DecompilerPool(lambda: GuiPyGhidraContext._setup_decompiler(program), size=2)

    @staticmethod
    def _dispose_decompiler(program_info: ProgramInfo) -> None:
        try:
            program_info.decompiler_pool.dispose()
        except Exception:
            logger.debug("Failed to dispose decompiler pool", exc_info=True)
