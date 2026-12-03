"""Windows access control and process isolation for the desktop control plane."""

import ctypes
import hashlib
import os
import stat
import subprocess
import threading
from contextlib import contextmanager
from ctypes import wintypes
from functools import lru_cache


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", wintypes.DWORD), ("descriptor", ctypes.c_void_p), ("inherit", wintypes.BOOL)]


class _StartupInfo(ctypes.Structure):
    _fields_ = [
        ("cb", wintypes.DWORD),
        ("reserved", wintypes.LPWSTR), ("desktop", wintypes.LPWSTR), ("title", wintypes.LPWSTR),
        ("x", wintypes.DWORD), ("y", wintypes.DWORD),
        ("width", wintypes.DWORD), ("height", wintypes.DWORD),
        ("columns", wintypes.DWORD), ("rows", wintypes.DWORD), ("fill", wintypes.DWORD),
        ("flags", wintypes.DWORD), ("show", wintypes.WORD), ("reserved_length", wintypes.WORD),
        ("reserved_data", ctypes.c_void_p),
        ("stdin", wintypes.HANDLE), ("stdout", wintypes.HANDLE), ("stderr", wintypes.HANDLE),
    ]


class _ProcessInformation(ctypes.Structure):
    _fields_ = [
        ("process", wintypes.HANDLE), ("thread", wintypes.HANDLE),
        ("pid", wintypes.DWORD), ("tid", wintypes.DWORD),
    ]


class _BasicJobLimits(ctypes.Structure):
    _fields_ = [
        ("process_time", ctypes.c_int64), ("job_time", ctypes.c_int64), ("flags", wintypes.DWORD),
        ("min_working_set", ctypes.c_size_t), ("max_working_set", ctypes.c_size_t),
        ("active_process_limit", wintypes.DWORD), ("affinity", ctypes.c_size_t),
        ("priority_class", wintypes.DWORD), ("scheduling_class", wintypes.DWORD),
    ]


class _ExtendedJobLimits(ctypes.Structure):
    _fields_ = [
        ("basic", _BasicJobLimits), ("io_counters", ctypes.c_uint64 * 6),
        ("process_memory_limit", ctypes.c_size_t), ("job_memory_limit", ctypes.c_size_t),
        ("peak_process_memory", ctypes.c_size_t), ("peak_job_memory", ctypes.c_size_t),
    ]


ERROR_ALREADY_EXISTS = 183
TOKEN_QUERY = 0x0008
TOKEN_USER = 1
SE_FILE_OBJECT = 1
OWNER_SECURITY_INFORMATION = 0x00000001
DACL_SECURITY_INFORMATION = 0x00000004
PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
CREATE_SUSPENDED = 0x00000004
JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
WAIT_OBJECT_0 = 0
WAIT_FAILED = 0xFFFFFFFF


def _bind(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = args
    return fn


if os.name == "nt":
    _kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi = ctypes.WinDLL("advapi32", use_last_error=True)
    _get_process = _bind(_kernel, "GetCurrentProcess", wintypes.HANDLE)
    _close_handle = _bind(_kernel, "CloseHandle", wintypes.BOOL, wintypes.HANDLE)
    _local_free = _bind(_kernel, "LocalFree", ctypes.c_void_p, ctypes.c_void_p)
    _open_token = _bind(_advapi, "OpenProcessToken", wintypes.BOOL, wintypes.HANDLE,
                        wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE))
    _get_token_info = _bind(_advapi, "GetTokenInformation", wintypes.BOOL, wintypes.HANDLE,
                            ctypes.c_int, ctypes.c_void_p, wintypes.DWORD, ctypes.POINTER(wintypes.DWORD))
    _sid_to_string = _bind(_advapi, "ConvertSidToStringSidW", wintypes.BOOL, ctypes.c_void_p,
                           ctypes.POINTER(wintypes.LPWSTR))
    _sddl_to_descriptor = _bind(_advapi, "ConvertStringSecurityDescriptorToSecurityDescriptorW", wintypes.BOOL,
                               wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p), ctypes.c_void_p)
    _get_dacl = _bind(_advapi, "GetSecurityDescriptorDacl", wintypes.BOOL, ctypes.c_void_p,
                      ctypes.POINTER(wintypes.BOOL), ctypes.POINTER(ctypes.c_void_p), ctypes.POINTER(wintypes.BOOL))
    _get_file_security = _bind(_advapi, "GetNamedSecurityInfoW", wintypes.DWORD, wintypes.LPWSTR,
                               ctypes.c_int, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
                               ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p))
    _set_file_security = _bind(_advapi, "SetNamedSecurityInfoW", wintypes.DWORD, wintypes.LPWSTR,
                               ctypes.c_int, wintypes.DWORD, *([ctypes.c_void_p] * 4))
    _create_directory = _bind(_kernel, "CreateDirectoryW", wintypes.BOOL, wintypes.LPCWSTR,
                              ctypes.POINTER(_SecurityAttributes))
    _create_event = _bind(_kernel, "CreateEventW", wintypes.HANDLE, ctypes.POINTER(_SecurityAttributes),
                          wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR)
    _set_event = _bind(_kernel, "SetEvent", wintypes.BOOL, wintypes.HANDLE)
    _wait = _bind(_kernel, "WaitForSingleObject", wintypes.DWORD, wintypes.HANDLE, wintypes.DWORD)
    _create_job = _bind(_kernel, "CreateJobObjectW", wintypes.HANDLE, ctypes.c_void_p, wintypes.LPCWSTR)
    _set_job_info = _bind(_kernel, "SetInformationJobObject", wintypes.BOOL, wintypes.HANDLE,
                          ctypes.c_int, ctypes.c_void_p, wintypes.DWORD)
    _assign_job = _bind(_kernel, "AssignProcessToJobObject", wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE)
    _in_job = _bind(_kernel, "IsProcessInJob", wintypes.BOOL, wintypes.HANDLE, wintypes.HANDLE,
                    ctypes.POINTER(wintypes.BOOL))
    _start_process = _bind(_kernel, "CreateProcessW", wintypes.BOOL, wintypes.LPCWSTR, wintypes.LPWSTR,
                             ctypes.c_void_p, ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
                             wintypes.LPCWSTR, ctypes.POINTER(_StartupInfo), ctypes.POINTER(_ProcessInformation))
    _resume_thread = _bind(_kernel, "ResumeThread", wintypes.DWORD, wintypes.HANDLE)
    _terminate = _bind(_kernel, "TerminateProcess", wintypes.BOOL, wintypes.HANDLE, wintypes.UINT)
    _open_process = _bind(_kernel, "OpenProcess", wintypes.HANDLE, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
    _process_times = _bind(_kernel, "GetProcessTimes", wintypes.BOOL,
                           wintypes.HANDLE, *([ctypes.POINTER(wintypes.FILETIME)] * 4))


@lru_cache(maxsize=1)
def _current_user_sid():
    token = wintypes.HANDLE()
    if not _open_token(_get_process(), TOKEN_QUERY, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        size = wintypes.DWORD()
        _get_token_info(token, TOKEN_USER, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        if not _get_token_info(token, TOKEN_USER, buf, size, ctypes.byref(size)):
            raise ctypes.WinError(ctypes.get_last_error())
        sid = ctypes.c_void_p.from_buffer(buf).value  # TOKEN_USER starts with the SID pointer.
        return _sid_text(sid)
    finally:
        _close_handle(token)


def _sid_text(sid):
    text = wintypes.LPWSTR()
    if not _sid_to_string(sid, ctypes.byref(text)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return text.value
    finally:
        _local_free(ctypes.cast(text, ctypes.c_void_p))


@contextmanager
def _private_descriptor(*, directory=False, file_access=True):
    inherit = "OICI" if directory else ""
    access = "FA" if file_access else "GA"
    sddl = "D:P" + "".join(f"(A;{inherit};{access};;;{sid})" for sid in (_current_user_sid(), "SY", "BA"))
    descriptor = ctypes.c_void_p()
    if not _sddl_to_descriptor(sddl, 1, ctypes.byref(descriptor), None):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        yield descriptor
    finally:
        _local_free(descriptor)


def _protect_path(path, *, directory, descriptor):
    info = path.lstat()
    if info.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        raise OSError(f"DroidBridge 用户数据路径不能是重解析点：{path}")
    if not (stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)):
        raise OSError(f"DroidBridge 用户数据路径类型无效：{path}")
    owner, current_descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    error = _get_file_security(str(path), SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION,
                               ctypes.byref(owner), None, None, None, ctypes.byref(current_descriptor))
    if error:
        raise ctypes.WinError(error)
    try:
        if _sid_text(owner) not in {_current_user_sid(), "S-1-5-18", "S-1-5-32-544"}:
            raise OSError(f"DroidBridge 用户数据路径的所有者不受信任：{path}")
    finally:
        _local_free(current_descriptor)
    present, defaulted = wintypes.BOOL(), wintypes.BOOL()
    dacl = ctypes.c_void_p()
    if not _get_dacl(descriptor, ctypes.byref(present), ctypes.byref(dacl), ctypes.byref(defaulted)):
        raise ctypes.WinError(ctypes.get_last_error())
    if not present.value or not dacl.value:
        raise OSError("DroidBridge 用户数据 ACL 缺失")
    error = _set_file_security(str(path), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                               None, None, dacl, None)
    if error:
        raise ctypes.WinError(error)


def protect_directory(path):
    if os.name != "nt":
        path.mkdir(mode=0o700, parents=True, exist_ok=True)
        if path.is_symlink():
            raise OSError(f"DroidBridge 用户数据目录不能是符号链接：{path}")
        path.chmod(0o700)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    with _private_descriptor(directory=True) as descriptor:
        attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        if not _create_directory(str(path), ctypes.byref(attributes)):
            error = ctypes.get_last_error()
            if error != ERROR_ALREADY_EXISTS:
                raise ctypes.WinError(error)
            _protect_path(path, directory=True, descriptor=descriptor)


def protect_file(path):
    if os.name == "nt":
        with _private_descriptor() as descriptor:
            _protect_path(path, directory=False, descriptor=descriptor)
    else:
        if path.is_symlink() or not path.is_file():
            raise OSError(f"DroidBridge 用户数据文件类型无效：{path}")
        path.chmod(0o600)


class InstanceSignal:
    """One event per data directory. Its only operation is requesting the UI window."""

    def __init__(self, directory):
        key = os.path.normcase(str(directory.resolve())).encode("utf-8")
        name = "Local\\DroidBridge." + hashlib.sha256(key).hexdigest()
        with _private_descriptor(file_access=False) as descriptor:
            attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
            ctypes.set_last_error(0)
            self._handle = _create_event(ctypes.byref(attributes), False, False, name)
            error = ctypes.get_last_error()
        if not self._handle:
            raise ctypes.WinError(error)
        self.owner = error != ERROR_ALREADY_EXISTS

    def request_window(self):
        if not _set_event(self._handle):
            raise ctypes.WinError(ctypes.get_last_error())

    def window_requested(self):
        return _wait(self._handle, 0) == WAIT_OBJECT_0

    def close(self):
        _close_handle(self._handle)


class BrowserJob:
    """Track the exact browser instance and its network subprocesses in an unnamed job."""

    def __init__(self):
        self._lock = threading.Lock()
        self._handle = _create_job(None, None)
        if not self._handle:
            raise ctypes.WinError(ctypes.get_last_error())
        limits = _ExtendedJobLimits()
        limits.basic.flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _set_job_info(self._handle, JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)):
            error = ctypes.WinError(ctypes.get_last_error())
            self.close()
            raise error

    def launch(self, args):
        startup = _StartupInfo(cb=ctypes.sizeof(_StartupInfo))
        info = _ProcessInformation()
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline(args))
        flags = CREATE_SUSPENDED | subprocess.DETACHED_PROCESS | subprocess.CREATE_NEW_PROCESS_GROUP
        # Assign the browser before it can start its network service or issue a request.
        with self._lock:
            if not self._handle:
                raise OSError("浏览器会话已关闭")
            if not _start_process(args[0], command, None, None, False, flags, None, None,
                                  ctypes.byref(startup), ctypes.byref(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                if not _assign_job(self._handle, info.process) or _resume_thread(info.thread) == WAIT_FAILED:
                    error = ctypes.WinError(ctypes.get_last_error())
                    _terminate(info.process, 1)
                    raise error
            finally:
                _close_handle(info.thread)
                _close_handle(info.process)

    def contains(self, pid, *, created_at=None):
        if pid <= 0 or (created_at is not None and created_at <= 0):
            return False
        with self._lock:
            if not self._handle:
                return False
            process = _open_process(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not process:
                return False
            try:
                if created_at is not None:
                    created, exited, kernel, user = (wintypes.FILETIME() for _ in range(4))
                    if not _process_times(process, ctypes.byref(created), ctypes.byref(exited),
                                          ctypes.byref(kernel), ctypes.byref(user)):
                        return False
                    if ((created.dwHighDateTime << 32) | created.dwLowDateTime) != created_at:
                        return False
                member = wintypes.BOOL()
                return bool(_in_job(process, self._handle, ctypes.byref(member)) and member.value)
            finally:
                _close_handle(process)

    def close(self):
        with self._lock:
            if self._handle:
                _close_handle(self._handle)
                self._handle = None
