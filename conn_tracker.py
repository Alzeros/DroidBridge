#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Stdlib-only active proxy connection tracker and Windows TCP process resolver."""
from __future__ import annotations

import ctypes
import heapq
import os
import socket
import struct
import threading
import time
from collections import Counter, OrderedDict, deque
from ctypes import wintypes
from pathlib import Path
from typing import Callable, NamedTuple

AF_INET = 2
AF_INET6 = 23
TCP_TABLE_OWNER_PID_ALL = 5
TCP_TABLE_OWNER_MODULE_CONNECTIONS = 7
_TCP_OPEN_STATES = {5, 6, 7, 8}  # ESTABLISHED, FIN_WAIT_1, FIN_WAIT_2, CLOSE_WAIT
_TCP4_OWNER_ROW = struct.Struct("<I4sI4sII")
_TCP6_OWNER_ROW = struct.Struct("<16sII16sIIII")
_TCP_OWNER_MODULE_FIELDS = struct.Struct("<Q128x")  # Bind FILETIME and 16 module slots
ERROR_INSUFFICIENT_BUFFER = 122
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
STILL_ACTIVE = 259
TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

ACTIVE_WINDOW_SECONDS = 3.0
RATE_WINDOW_SECONDS = 2.0
_RATE_BUCKETS_PER_SEC = 4
_RATE_WINDOW_BUCKETS = int(RATE_WINDOW_SECONDS * _RATE_BUCKETS_PER_SEC)
_PROC_STATS_MAX = 256
_HISTORY_RECENT_MAX = 1000
_HISTORY_LARGEST_MAX = 100
_PID_CACHE_TTL = 10.0
_PID_CACHE_MAX = 256
_TREE_CACHE_TTL = 2.0
_ANCESTOR_MAX_DEPTH = 12


class TcpProcessOwner(NamedTuple):
    pid: int = 0
    name: str = ""
    path: str = ""
    created_at: int = 0


class _FILETIME(ctypes.Structure):
    _fields_ = [
        ("dwLowDateTime", wintypes.DWORD),
        ("dwHighDateTime", wintypes.DWORD),
    ]


class _PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


if os.name == "nt":
    _iphlpapi = ctypes.WinDLL("iphlpapi", use_last_error=True)
    _iphlpapi.GetExtendedTcpTable.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
        wintypes.ULONG,
        ctypes.c_int,
        wintypes.ULONG,
    ]
    _iphlpapi.GetExtendedTcpTable.restype = wintypes.DWORD

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _kernel32.OpenProcess.restype = wintypes.HANDLE
    _kernel32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    _kernel32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
    ]
    _kernel32.GetProcessTimes.restype = wintypes.BOOL
    _kernel32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _kernel32.GetExitCodeProcess.restype = wintypes.BOOL
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _kernel32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32FirstW.restype = wintypes.BOOL
    _kernel32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _kernel32.Process32NextW.restype = wintypes.BOOL
else:
    _iphlpapi = None
    _kernel32 = None


_pid_cache_lock = threading.Lock()
_pid_cache: dict[int, tuple[float, str, str, int]] = {}
_tree_cache_lock = threading.Lock()
_tree_cache: tuple[float, dict[int, tuple[int, str]]] = (0.0, {})
_ancestor_cache_lock = threading.Lock()
_ancestor_cache: dict[tuple[int, int], tuple[float, list[dict]]] = {}


def _snapshot_process_tree(force: bool = False) -> dict[int, tuple[int, str]]:
    """Return {pid: (parent_pid, exe_name)} for running Windows processes."""
    if os.name != "nt" or _kernel32 is None:
        return {}
    now = time.monotonic()
    if not force:
        with _tree_cache_lock:
            ts, cached = _tree_cache
            if cached and now - ts < _TREE_CACHE_TTL:
                return cached

    snap = _kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snap or snap == INVALID_HANDLE_VALUE:
        return {}
    entry = _PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
    tree: dict[int, tuple[int, str]] = {}
    try:
        more = _kernel32.Process32FirstW(snap, ctypes.byref(entry))
        while more:
            tree[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), str(entry.szExeFile or ""))
            more = _kernel32.Process32NextW(snap, ctypes.byref(entry))
    finally:
        _kernel32.CloseHandle(snap)

    with _tree_cache_lock:
        globals()["_tree_cache"] = (now, tree)
    return tree


def _lookup_pid_name_toolhelp(target_pid: int) -> str:
    if _kernel32 is None or target_pid <= 0:
        return ""
    tree = _snapshot_process_tree(force=False)
    info = tree.get(target_pid)
    if info is None:
        tree = _snapshot_process_tree(force=True)
        info = tree.get(target_pid)
    return info[1] if info else ""


def _resolve_pid_meta(pid: int, *, use_cache: bool = True, require_running: bool = False) -> tuple[str, str, int]:
    """Return (process_name, full_path, creation_time_100ns) for a Windows PID."""
    if os.name != "nt" or _kernel32 is None or pid <= 0:
        return "", "", 0
    now = time.monotonic()
    if use_cache and not require_running:
        with _pid_cache_lock:
            cached = _pid_cache.get(pid)
            if cached and now - cached[0] < _PID_CACHE_TTL:
                return cached[1], cached[2], cached[3]

    full_path = ""
    proc_name = ""
    creation_time = 0
    handle = _kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
    if handle:
        try:
            size = wintypes.DWORD(1024)
            buf = ctypes.create_unicode_buffer(1024)
            if _kernel32.QueryFullProcessImageNameW(handle, 0, buf, ctypes.byref(size)):
                full_path = buf.value
                proc_name = Path(full_path).name
            ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
            if _kernel32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
                creation_time = (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)
            if require_running:
                exit_code = wintypes.DWORD()
                if not _kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code)) or exit_code.value != STILL_ACTIVE:
                    return "", "", 0
        finally:
            _kernel32.CloseHandle(handle)
    if not proc_name:
        proc_name = _lookup_pid_name_toolhelp(pid)

    with _pid_cache_lock:
        if len(_pid_cache) >= _PID_CACHE_MAX:
            _pid_cache.clear()
        _pid_cache[pid] = (now, proc_name, full_path, creation_time)
    return proc_name, full_path, creation_time


def resolve_process_ancestors(
    pid: int,
    max_depth: int | None = None,
    *,
    expected_creation: int | None = None,
    _tree_provider: Callable[[bool], dict[int, tuple[int, str]]] | None = None,
    _meta_provider: Callable[[int], tuple[str, str, int]] | None = None,
) -> list[dict]:
    """Walk parent PIDs upward (nearest parent first), guarding cycles and PID reuse."""
    if pid <= 0 or (max_depth is not None and max_depth <= 0):
        return []
    native_lookup = _tree_provider is None and _meta_provider is None
    if native_lookup and (os.name != "nt" or _kernel32 is None):
        return []

    verified = expected_creation is not None
    use_cache = native_lookup and not verified
    get_tree = _tree_provider or _snapshot_process_tree
    get_meta = _meta_provider or (lambda process_id: _resolve_pid_meta(process_id, require_running=verified))

    # Check the socket owner's generation after taking the fresh tree snapshot.
    tree = get_tree(True) if verified else {}
    _, self_path, self_ctime = get_meta(pid)
    if verified and (not self_path or self_ctime <= 0 or self_ctime != expected_creation):
        return []
    now = time.monotonic()
    cache_key = (pid, self_ctime)
    if use_cache:
        with _ancestor_cache_lock:
            cached = _ancestor_cache.get(cache_key)
            if cached and now - cached[0] < _PID_CACHE_TTL:
                return [dict(item) for item in cached[1]]

    if not verified:
        tree = get_tree(False)
        if pid not in tree:
            tree = get_tree(True)
    if max_depth is None:
        max_depth = len(tree) if verified else _ANCESTOR_MAX_DEPTH

    ancestors: list[dict] = []
    visited = {pid}
    cur_pid = pid
    child_ctime = self_ctime
    for _ in range(max_depth):
        node = tree.get(cur_pid)
        if not node:
            break
        ppid = int(node[0] or 0)
        if ppid <= 0 or ppid in visited:
            break
        visited.add(ppid)
        p_name, p_path, p_ctime = get_meta(ppid)
        if verified and (ppid not in tree or not p_path or p_ctime <= 0):
            break
        if not p_name:
            parent_node = tree.get(ppid)
            if parent_node:
                p_name = parent_node[1]
        # Guard against Windows PID reuse: a real parent cannot be created after its child.
        if child_ctime > 0 and p_ctime > 0 and p_ctime > child_ctime:
            break
        if p_name or p_path:
            ancestors.append({
                "pid": ppid,
                "process": p_name,
                "process_path": p_path,
            })
        cur_pid = ppid
        if p_ctime > 0:
            child_ctime = p_ctime

    if use_cache:
        with _ancestor_cache_lock:
            if len(_ancestor_cache) >= _PID_CACHE_MAX:
                _ancestor_cache.clear()
            _ancestor_cache[cache_key] = (now, [dict(item) for item in ancestors])
    return ancestors


def _query_tcp_table_bytes(af: int, table_class: int = TCP_TABLE_OWNER_PID_ALL) -> bytes | None:
    if _iphlpapi is None:
        return None
    size = wintypes.DWORD(0)
    res = _iphlpapi.GetExtendedTcpTable(None, ctypes.byref(size), False, af, table_class, 0)
    if res != ERROR_INSUFFICIENT_BUFFER and res != 0:
        return None
    for _ in range(3):
        alloc = max(int(size.value) + 4096, 4096)
        buf = ctypes.create_string_buffer(alloc)
        size = wintypes.DWORD(alloc)
        res = _iphlpapi.GetExtendedTcpTable(buf, ctypes.byref(size), False, af, table_class, 0)
        if res == 0:
            return buf.raw[: int(size.value)]
        if res != ERROR_INSUFFICIENT_BUFFER:
            return None
    return None


def resolve_local_tcp_process(
    client_addr: tuple | None,
    server_port: int,
    exclude_pid: int | None = None,
    *,
    server_host: str | None = None,
) -> TcpProcessOwner:
    """Identify the local process owning a TCP client socket connected to server_port.

    Passing server_host also verifies the endpoint and the owning process generation.
    The result includes the owning process's creation time for ancestry checks.
    """
    if os.name != "nt" or _iphlpapi is None or not client_addr or len(client_addr) < 2:
        return TcpProcessOwner()
    client_ip = str(client_addr[0] or "")
    ipv6 = ":" in client_ip
    strict = server_host is not None
    family = socket.AF_INET6 if ipv6 else socket.AF_INET
    try:
        client_port = int(client_addr[1])
        srv_port = int(server_port)
        client_ip_bytes = socket.inet_pton(family, client_ip.split("%", 1)[0])
        server_ip_bytes = socket.inet_pton(family, server_host.split("%", 1)[0]) if strict else None
    except (TypeError, ValueError, OSError):
        return TcpProcessOwner()

    owner_table = TCP_TABLE_OWNER_MODULE_CONNECTIONS if strict else TCP_TABLE_OWNER_PID_ALL
    raw = _query_tcp_table_bytes(AF_INET6 if ipv6 else AF_INET, owner_table)
    if not raw or len(raw) < 4:
        return TcpProcessOwner()
    count = struct.unpack_from("<I", raw, 0)[0]
    row = _TCP6_OWNER_ROW if ipv6 else _TCP4_OWNER_ROW
    row_size = row.size + (_TCP_OWNER_MODULE_FIELDS.size if strict else 0)
    expected_endpoint = (client_ip_bytes, client_port, srv_port)
    # The module rows contain a 64-bit timestamp and begin on an 8-byte boundary.
    offset = 8 if strict else 4
    for _ in range(count):
        if offset + row_size > len(raw):
            break
        if ipv6:
            (
                local_ip, _local_scope, local_port,
                remote_ip, _remote_scope, remote_port,
                state, pid,
            ) = row.unpack_from(raw, offset)
        else:
            state, local_ip, local_port, remote_ip, remote_port, pid = row.unpack_from(raw, offset)
        tail_offset = offset + row.size
        offset += row_size
        endpoint = (local_ip, socket.ntohs(local_port & 0xFFFF), socket.ntohs(remote_port & 0xFFFF))
        if endpoint != expected_endpoint or pid == 0 or pid == exclude_pid:
            continue
        if strict and (remote_ip != server_ip_bytes or state not in _TCP_OPEN_STATES):
            continue
        name, path, process_created = _resolve_pid_meta(pid, use_cache=not strict)
        if strict:
            (socket_bound,) = _TCP_OWNER_MODULE_FIELDS.unpack_from(raw, tail_offset)
            if not 0 < process_created <= socket_bound:
                break
        return TcpProcessOwner(pid, name, path, process_created)
    return TcpProcessOwner()


def resolve_local_tcp_owner(
    client_addr: tuple | None,
    server_port: int,
    exclude_pid: int | None = None,
    *,
    server_host: str | None = None,
) -> tuple[int, str, str]:
    return resolve_local_tcp_process(client_addr, server_port, exclude_pid, server_host=server_host)[:3]


def _format_target(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _close_socket_quiet(sock: socket.socket | None):
    if sock is None:
        return
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    try:
        sock.close()
    except OSError:
        pass


class _SlidingRateMeter:
    """O(1) sliding-window byte rate meter (0.25s buckets over 2.0s window)."""

    __slots__ = ("_buckets",)

    def __init__(self):
        self._buckets: deque[list[int]] = deque()

    def add(self, tx: int, rx: int, now_mono: float):
        if tx <= 0 and rx <= 0:
            return
        b = int(now_mono * _RATE_BUCKETS_PER_SEC)
        if self._buckets and self._buckets[-1][0] == b:
            self._buckets[-1][1] += tx
            self._buckets[-1][2] += rx
        else:
            self._buckets.append([b, tx, rx])
        cutoff = b - _RATE_WINDOW_BUCKETS
        while self._buckets and self._buckets[0][0] <= cutoff:
            self._buckets.popleft()

    def rate(self, now_mono: float, window_s: float = RATE_WINDOW_SECONDS) -> tuple[int, int]:
        b = int(now_mono * _RATE_BUCKETS_PER_SEC)
        cutoff = b - _RATE_WINDOW_BUCKETS
        while self._buckets and self._buckets[0][0] <= cutoff:
            self._buckets.popleft()
        if not self._buckets:
            return 0, 0
        tx = sum(item[1] for item in self._buckets)
        rx = sum(item[2] for item in self._buckets)
        span = max(0.5, min(RATE_WINDOW_SECONDS, float(window_s)))
        return int(round(tx / span)), int(round(rx / span))


class _ProcessTrafficStats:
    """Cumulative session traffic and live speed for one process attribution chain."""

    __slots__ = (
        "process",
        "process_path",
        "ancestors",
        "tx_bytes",
        "rx_bytes",
        "tx_by_action",
        "rx_by_action",
        "conn_count",
        "last_seen_at",
        "last_seen_time",
        "rate",
    )

    def __init__(self, process: str, process_path: str, ancestors: list[dict], now_wall: float):
        self.process = process
        self.process_path = process_path
        self.ancestors = [
            {
                "process": str(a.get("process") or ""),
                "process_path": str(a.get("process_path") or ""),
            }
            for a in (ancestors or ())
        ]
        self.tx_bytes = 0
        self.rx_bytes = 0
        # Rejected requests never reach a registered connection, so only PROXY/DIRECT carry bytes
        self.tx_by_action = {"PROXY": 0, "DIRECT": 0}
        self.rx_by_action = {"PROXY": 0, "DIRECT": 0}
        self.conn_count = 0
        self.last_seen_at = now_wall
        self.last_seen_time = time.strftime("%H:%M:%S", time.localtime(now_wall))
        self.rate = _SlidingRateMeter()

    def to_dict(self, now_mono: float) -> dict:
        tx_bps, rx_bps = self.rate.rate(now_mono)
        return {
            "process": self.process,
            "process_path": self.process_path,
            "ancestors": [dict(a) for a in self.ancestors],
            "tx_bytes": self.tx_bytes,
            "rx_bytes": self.rx_bytes,
            "tx_by_action": dict(self.tx_by_action),
            "rx_by_action": dict(self.rx_by_action),
            "tx_bps": tx_bps,
            "rx_bps": rx_bps,
            "conn_count": self.conn_count,
            "last_seen_time": self.last_seen_time,
        }


def _make_proc_key(process: str, process_path: str, ancestors: list[dict]) -> tuple:
    anc_sig = tuple(
        (str(a.get("process") or "").lower(), str(a.get("process_path") or "").lower())
        for a in (ancestors or ())
    )
    return (str(process or "").lower(), str(process_path or "").lower(), anc_sig)


class ActiveConnection:
    """Represents one live proxied or direct connection currently passing through DroidBridge."""

    __slots__ = (
        "id",
        "host",
        "port",
        "target",
        "protocol",
        "action",
        "rule",
        "client_addr",
        "pid",
        "process",
        "process_path",
        "ancestors",
        "started_at",
        "started_time",
        "started_mono",
        "last_active_mono",
        "tx_bytes",
        "rx_bytes",
        "closed_by_user",
        "counted_in_stats",
        "_history_tx_base",
        "_history_rx_base",
        "_rate",
        "_on_bytes",
        "_left",
        "_right",
        "_lock",
    )

    def __init__(
        self,
        conn_id: str,
        host: str,
        port: int,
        protocol: str,
        action: str,
        rule: str,
        client_addr: str,
        pid: int,
        process: str,
        process_path: str,
        left_sock: socket.socket | None,
        right_sock: socket.socket | None,
        ancestors: list[dict] | tuple[dict, ...] = (),
        on_bytes: Callable[[int, int, float], None] | None = None,
        lock=None,
    ):
        now_wall = time.time()
        now_mono = time.monotonic()
        self.id = conn_id
        self.host = host
        self.port = int(port)
        self.target = _format_target(host, self.port)
        self.protocol = protocol
        self.action = action
        self.rule = rule
        self.client_addr = client_addr
        self.pid = int(pid or 0)
        self.process = process
        self.process_path = process_path
        self.ancestors = tuple(dict(item) for item in (ancestors or ()))
        self.started_at = now_wall
        self.started_time = time.strftime("%H:%M:%S", time.localtime(now_wall))
        self.started_mono = now_mono
        self.last_active_mono = now_mono
        self.tx_bytes = 0
        self.rx_bytes = 0
        self.closed_by_user = False
        self.counted_in_stats = True
        self._history_tx_base = 0
        self._history_rx_base = 0
        self._rate = _SlidingRateMeter()
        self._on_bytes = on_bytes
        self._left = left_sock
        self._right = right_sock
        self._lock = lock if lock is not None else threading.RLock()

    def add_tx(self, count: int):
        if count <= 0:
            return
        with self._lock:
            now = time.monotonic()
            self.tx_bytes += count
            self.last_active_mono = now
            self._rate.add(count, 0, now)
            if self._on_bytes is not None:
                self._on_bytes(count, 0, now)

    def add_rx(self, count: int):
        if count <= 0:
            return
        with self._lock:
            now = time.monotonic()
            self.rx_bytes += count
            self.last_active_mono = now
            self._rate.add(0, count, now)
            if self._on_bytes is not None:
                self._on_bytes(0, count, now)

    def force_close(self):
        with self._lock:
            self.closed_by_user = True
            left, right = self._left, self._right
            self._left = None
            self._right = None
        _close_socket_quiet(left)
        _close_socket_quiet(right)

    def to_dict(self, now_mono: float) -> dict:
        with self._lock:
            elapsed = max(0.0, now_mono - self.started_mono)
            duration_s = int(elapsed)
            idle_s = max(0.0, now_mono - self.last_active_mono)
            tx_bps, rx_bps = self._rate.rate(now_mono, window_s=elapsed)
            return {
                "id": self.id,
                "host": self.host,
                "port": self.port,
                "target": self.target,
                "protocol": self.protocol,
                "action": self.action,
                "rule": self.rule,
                "client": self.client_addr,
                "pid": self.pid,
                "process": self.process,
                "process_path": self.process_path,
                "ancestors": [dict(item) for item in self.ancestors],
                "started_time": self.started_time,
                "duration_s": duration_s,
                "tx_bytes": self.tx_bytes,
                "rx_bytes": self.rx_bytes,
                "tx_bps": tx_bps,
                "rx_bps": rx_bps,
                "active": idle_s <= ACTIVE_WINDOW_SECONDS,
            }

    def reset_history_bytes(self, *, counted_in_stats: bool):
        with self._lock:
            self._history_tx_base = self.tx_bytes
            self._history_rx_base = self.rx_bytes
            self.counted_in_stats = counted_in_stats

    def finished_row(self, *, closed_by_user: bool) -> dict | None:
        with self._lock:
            tx = self.tx_bytes - self._history_tx_base
            rx = self.rx_bytes - self._history_rx_base
            if not (tx or rx):
                return None
            ended_at = time.time()
            return {
                **self.to_dict(time.monotonic()),
                "ended_at": ended_at,
                "ended_time": time.strftime("%m-%d %H:%M:%S", time.localtime(ended_at)),
                "tx_bytes": tx,
                "rx_bytes": rx,
                "tx_bps": 0,
                "rx_bps": 0,
                "active": False,
                "closed_by_user": closed_by_user,
            }


class _ConnectionHistory:
    """Keep recent closes and large transfers globally and per process group."""

    def __init__(self):
        self.total = 0
        self._recent = deque(maxlen=_HISTORY_RECENT_MAX)
        self._largest = {"tx_bytes": [], "rx_bytes": []}
        self._owner_largest: OrderedDict[tuple, dict[str, tuple[int, dict]]] = OrderedDict()

    def append(self, row: dict, owner_key: tuple):
        self.total += 1
        entry = (self.total, row)
        self._recent.append(entry)
        owner_rows = self._owner_largest.setdefault(owner_key, {})
        self._owner_largest.move_to_end(owner_key)
        if len(self._owner_largest) > _PROC_STATS_MAX:
            self._owner_largest.popitem(last=False)
        for field, heap in self._largest.items():
            if not row[field]:
                continue
            previous = owner_rows.get(field)
            if previous is None or row[field] >= previous[1][field]:
                owner_rows[field] = entry
            item = (row[field], self.total, row)
            if len(heap) < _HISTORY_LARGEST_MAX:
                heapq.heappush(heap, item)
            else:
                heapq.heappushpop(heap, item)

    def rows(self) -> list[dict]:
        by_order = dict(self._recent)
        for heap in self._largest.values():
            by_order.update((order, row) for _, order, row in heap)
        for owner_rows in self._owner_largest.values():
            by_order.update(owner_rows.values())
        return [by_order[order] for order in sorted(by_order, reverse=True)]


class ConnectionRegistry:
    """Track live connections, completed transfers, and cumulative traffic."""

    def __init__(
        self,
        owner_resolver: Callable[..., tuple[int, str, str] | TcpProcessOwner] | None = None,
        ancestor_resolver: Callable[..., list[dict]] | None = None,
    ):
        self._owner_resolver = owner_resolver or resolve_local_tcp_process
        if ancestor_resolver is not None:
            self._ancestor_resolver: Callable[..., list[dict]] | None = ancestor_resolver
        elif owner_resolver is None:
            self._ancestor_resolver = resolve_process_ancestors
        else:
            self._ancestor_resolver = None
        # A transfer updates its connection and cumulative counters in the same lock.
        self._lock = threading.RLock()
        self._seq = 0
        self._conns: dict[str, ActiveConnection] = {}
        self._closing: dict[str, ActiveConnection] = {}
        self._history = _ConnectionHistory()
        self._history_revision = 0
        self._conn_proc_key: dict[str, tuple] = {}
        self._global_rate = _SlidingRateMeter()
        self._cum_tx = 0
        self._cum_rx = 0
        self._stats_since = time.strftime("%H:%M:%S", time.localtime(time.time()))
        self._proc_stats: dict[tuple, _ProcessTrafficStats] = {}

    def _record_bytes(self, proc_key: tuple, tx: int, rx: int, now_mono: float, action: str = ""):
        now_wall = time.time()
        with self._lock:
            self._cum_tx += tx
            self._cum_rx += rx
            self._global_rate.add(tx, rx, now_mono)
            stat = self._proc_stats.get(proc_key)
            if stat is not None:
                stat.tx_bytes += tx
                stat.rx_bytes += rx
                if action in stat.tx_by_action:
                    stat.tx_by_action[action] += tx
                    stat.rx_by_action[action] += rx
                stat.rate.add(tx, rx, now_mono)
                stat.last_seen_at = now_wall
                stat.last_seen_time = time.strftime("%H:%M:%S", time.localtime(now_wall))

    def resolve_client_process(
        self,
        client_addr: tuple | None,
        server_port: int,
        *,
        server_host: str | None = None,
    ) -> TcpProcessOwner:
        try:
            if server_host is None:
                owner = self._owner_resolver(client_addr, server_port)
            else:
                owner = self._owner_resolver(client_addr, server_port, server_host=server_host)
            if isinstance(owner, TcpProcessOwner):
                return owner
            pid, name, path = owner
            return TcpProcessOwner(int(pid or 0), str(name or ""), str(path or ""))
        except Exception:
            return TcpProcessOwner()

    def resolve_client_ancestors(self, owner: TcpProcessOwner, *, verify: bool = False) -> list[dict]:
        if owner.pid <= 0 or self._ancestor_resolver is None or (verify and owner.created_at <= 0):
            return []
        try:
            if verify:
                return list(self._ancestor_resolver(owner.pid, expected_creation=owner.created_at) or [])
            return list(self._ancestor_resolver(owner.pid) or [])
        except Exception:
            return []

    def resolve_owner(
        self,
        client_addr: tuple | None,
        server_port: int,
        *,
        server_host: str | None = None,
    ) -> tuple[int, str, str, list[dict]]:
        owner = self.resolve_client_process(client_addr, server_port, server_host=server_host)
        return owner.pid, owner.name, owner.path, self.resolve_client_ancestors(owner)

    def register(
        self,
        *,
        host: str,
        port: int,
        protocol: str,
        action: str,
        rule: str,
        client_addr: tuple | None,
        server_port: int,
        left_sock: socket.socket | None,
        right_sock: socket.socket | None,
        owner_info: tuple[int, str, str, list[dict]] | None = None,
    ) -> ActiveConnection:
        if owner_info is not None:
            pid, proc_name, proc_path, ancestors = owner_info
        else:
            pid, proc_name, proc_path, ancestors = self.resolve_owner(client_addr, server_port)
        client_str = (
            f"{client_addr[0]}:{client_addr[1]}"
            if client_addr and len(client_addr) >= 2
            else ""
        )
        proc_key = _make_proc_key(proc_name, proc_path, ancestors)
        now_wall = time.time()
        with self._lock:
            self._seq += 1
            conn_id = f"c{self._seq}"
            stat = self._proc_stats.get(proc_key)
            if stat is None:
                if len(self._proc_stats) >= _PROC_STATS_MAX:
                    active_keys = set(self._conn_proc_key.values())
                    idle_keys = [k for k in self._proc_stats if k not in active_keys]
                    if idle_keys:
                        oldest = min(idle_keys, key=lambda k: self._proc_stats[k].last_seen_at)
                        self._proc_stats.pop(oldest, None)
                stat = _ProcessTrafficStats(proc_name, proc_path, ancestors, now_wall)
                self._proc_stats[proc_key] = stat
            stat.conn_count += 1
            stat.last_seen_at = now_wall
            stat.last_seen_time = time.strftime("%H:%M:%S", time.localtime(now_wall))
            conn = ActiveConnection(
                conn_id=conn_id,
                host=host,
                port=port,
                protocol=protocol,
                action=action,
                rule=rule,
                client_addr=client_str,
                pid=pid,
                process=proc_name,
                process_path=proc_path,
                ancestors=ancestors,
                on_bytes=lambda tx, rx, now, pk=proc_key, act=action: self._record_bytes(pk, tx, rx, now, act),
                lock=self._lock,
                left_sock=left_sock,
                right_sock=right_sock,
            )
            self._conns[conn_id] = conn
            self._conn_proc_key[conn_id] = proc_key
            return conn

    def unregister(self, conn_id: str):
        with self._lock:
            closing = self._closing.pop(conn_id, None)
            conn = closing or self._conns.pop(conn_id, None)
            if conn is None:
                return
            pk = self._conn_proc_key.pop(conn_id)
            row = conn.finished_row(closed_by_user=closing is not None or conn.closed_by_user)
            if row is not None:
                self._history.append(row, pk)
                self._history_revision += 1
            stat = self._proc_stats.get(pk)
            if stat is None:
                return
            if not conn.counted_in_stats and row is not None:
                stat.conn_count += 1
            elif conn.counted_in_stats and conn.pid <= 0 and not (
                conn.process or conn.process_path or conn.tx_bytes or conn.rx_bytes
            ):
                stat.conn_count = max(0, stat.conn_count - 1)
            if not (stat.conn_count or stat.tx_bytes or stat.rx_bytes) and pk not in self._conn_proc_key.values():
                self._proc_stats.pop(pk, None)

    def count(self) -> int:
        with self._lock:
            return len(self._conns)

    def close_one(self, conn_id: str) -> int:
        with self._lock:
            conn = self._conns.pop(conn_id, None)
            if conn is None:
                return 0
            # The relay may still be reporting its final transfer before unregistering.
            self._closing[conn_id] = conn
        conn.force_close()
        return 1

    def close_all(self) -> int:
        with self._lock:
            items = list(self._conns.values())
            self._closing.update(self._conns)
            self._conns.clear()
        for conn in items:
            conn.force_close()
        return len(items)

    def reset_stats(self):
        """Clear history and cumulative counters while retaining live connections."""
        now_wall = time.time()
        with self._lock:
            self._cum_tx = 0
            self._cum_rx = 0
            self._stats_since = time.strftime("%H:%M:%S", time.localtime(now_wall))
            self._history = _ConnectionHistory()
            self._history_revision += 1
            for conn in self._conns.values():
                conn.reset_history_bytes(counted_in_stats=True)
            for conn in self._closing.values():
                conn.reset_history_bytes(counted_in_stats=False)
            active_counts = Counter(self._conn_proc_key[conn_id] for conn_id in self._conns)
            tracked_keys = set(self._conn_proc_key.values())
            for pk, stat in list(self._proc_stats.items()):
                if pk not in tracked_keys:
                    self._proc_stats.pop(pk, None)
                else:
                    stat.tx_bytes = 0
                    stat.rx_bytes = 0
                    stat.tx_by_action = {"PROXY": 0, "DIRECT": 0}
                    stat.rx_by_action = {"PROXY": 0, "DIRECT": 0}
                    stat.conn_count = active_counts[pk]
                    stat.last_seen_at = now_wall
                    stat.last_seen_time = self._stats_since

    def snapshot(self) -> dict:
        with self._lock:
            now_mono = time.monotonic()
            rows = [conn.to_dict(now_mono) for conn in reversed(self._conns.values())]
            tx_bps, rx_bps = self._global_rate.rate(now_mono)
            cum_tx = self._cum_tx
            cum_rx = self._cum_rx
            stats_since = self._stats_since
            proc_rows = [
                stat.to_dict(now_mono) for stat in self._proc_stats.values()
                if stat.conn_count or stat.tx_bytes or stat.rx_bytes
            ]
        total_tx = sum(r["tx_bytes"] for r in rows)
        total_rx = sum(r["rx_bytes"] for r in rows)
        return {
            "ok": True,
            "connections": rows,
            "total": len(rows),
            "total_tx": total_tx,
            "total_rx": total_rx,
            "tx_bps": tx_bps,
            "rx_bps": rx_bps,
            "cumulative_tx": cum_tx,
            "cumulative_rx": cum_rx,
            "stats_since": stats_since,
            "process_stats": proc_rows,
        }

    def history_snapshot(self, revision: str = "") -> dict:
        with self._lock:
            current = self._history_revision
            if revision == str(current):
                return {"ok": True, "revision": current, "unchanged": True}
            rows = self._history.rows()
            total = self._history.total
        return {
            "ok": True,
            "revision": current,
            "connections": [{**row, "ancestors": [dict(item) for item in row["ancestors"]]} for row in rows],
            "total": total,
        }
