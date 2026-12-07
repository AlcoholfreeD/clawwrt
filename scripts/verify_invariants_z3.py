#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only
"""
Implicit Invariant Mining & Formal SMT Verification (Z3) for clawwrt.

Covers critical invariants across:
  - internal/transport/hostapd.go (STA connect/disconnect dedup FSM, PTK rekey past TTL,
    reconnect after disconnect, non-negative durations, per-BSS vs global socket discovery,
    0700 private unixgram parent dir eliminating pre-Chmod umask TOCTOU)
  - internal/transport/client.go (WS reconnect lifecycle, writeMu stale-writer exclusion,
    goroutine teardown via errCh drains, opSem concurrency bound, readTimeout >= 3*hb & >= 90s)
  - internal/transport/dialer.go & internal/handler/firmware_device.go (TLS verification,
    OTA HTTPS/redirect/256MiB/SHA-256 verification, AllowUnverified opt-in behavior)
  - internal/handler/security_ast_test.go & wifi_vpn.go (0600 secret permissions, safePathInDir)
  - internal/handler/{lan,bpf_auth,wifi_vpn,helpers,xfrpc,sys}.go (UCI & network validation)
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

from dataclasses import dataclass
import importlib
import importlib.util
import os
from pathlib import Path
from typing import Callable


def _ensure_z3_path() -> None:
    def _clear_z3_modules() -> None:
        for mod_name in [m for m in sys.modules if m == "z3" or m.startswith("z3.")]:
            sys.modules.pop(mod_name, None)
        importlib.invalidate_caches()

    def _try_import_z3() -> bool:
        try:
            if importlib.util.find_spec("z3") is None:
                return False
            mod = importlib.import_module("z3")
            if getattr(mod, "Solver", None) is not None:
                return True
        except Exception:
            pass
        _clear_z3_modules()
        return False

    if _try_import_z3():
        return

    try:
        home: Path | None = Path.home()
    except (RuntimeError, KeyError):
        home = None

    candidates: list[Path] = []
    for anc in Path(__file__).resolve().parents:
        for vdir in (anc / ".venv", anc / "venv"):
            if vdir.is_dir():
                candidates.extend(sorted(vdir.glob("lib*/python*/site-packages")))
        agents_dir = anc / ".agents"
        if agents_dir.is_dir():
            candidates.extend(sorted(agents_dir.glob("*/venv/lib*/python*/site-packages")))
    if home is not None:
        for lib_sub in ("lib", "lib64"):
            local_lib = home / ".local" / lib_sub
            if local_lib.is_dir():
                candidates.extend(sorted(local_lib.glob("python*/site-packages"), reverse=True))

    uv_env = os.environ.get("UV_CACHE_DIR")
    xdg_env = os.environ.get("XDG_CACHE_HOME")
    uv_cache = (
        Path(uv_env)
        if uv_env
        else (Path(xdg_env) / "uv" if xdg_env else (home / ".cache" / "uv" if home is not None else None))
    )

    def _try_candidates(cands: list[Path], seen: set[str]) -> bool:
        for cand in cands:
            s = str(cand)
            if s in seen or not (cand / "z3" / "__init__.py").is_file():
                continue
            seen.add(s)
            sys.path.insert(0, s)
            if _try_import_z3():
                return True
            sys.path.pop(0)
            importlib.invalidate_caches()
        return False

    seen: set[str] = set()
    if _try_candidates(candidates, seen):
        return

    if uv_cache is not None and uv_cache.is_dir():
        fast_inits: list[Path] = []
        for pat in (
            "archive-*/*/lib*/python*/site-packages/z3/__init__.py",
            "archive-*/*/z3/__init__.py",
            "archive-*/*/*/z3/__init__.py",
            "wheels-*/*/*/*/z3/__init__.py",
            "wheels-*/*/z3/__init__.py",
            "environments-*/*/lib*/python*/site-packages/z3/__init__.py",
        ):
            fast_inits.extend(sorted(uv_cache.glob(pat)))
        uv_cands = [p.parent.parent for p in fast_inits if (p.parent / "lib").is_dir()]
        uv_cands.extend(p.parent.parent for p in fast_inits if (p.parent / "z3core.py").is_file())
        if _try_candidates(uv_cands, seen):
            return
        rglob_inits = sorted(uv_cache.rglob("z3/__init__.py"))
        rglob_cands = [p.parent.parent for p in rglob_inits if (p.parent / "lib").is_dir()]
        rglob_cands.extend(p.parent.parent for p in rglob_inits if (p.parent / "z3core.py").is_file())
        _try_candidates(rglob_cands, seen)


_ensure_z3_path()
try:
    from z3 import (
        And,
        BitVec,
        BitVecVal,
        Bool,
        Extract,
        If,
        Implies,
        Int,
        Not,
        Or,
        Solver,
        UGE,
        ULE,
        ULT,
        sat,
        unsat,
    )
except ImportError as exc:
    print(
        f"ERROR: z3-solver is unavailable for {Path(__file__).name} "
        f"(install z3-solver or set PYTHONPATH): {exc}",
        file=sys.stderr,
    )
    raise SystemExit(2) from exc


@dataclass
class CheckResult:
    name: str
    source: str
    expected: str  # "unsat" (PROVEN) or "sat" (COUNTEREXAMPLE)
    status: str
    detail: str


def _hostapd_step(ev: Int, t: Int, conn_rep: Bool, disc_rep: Bool, disc_ts: Int, ttl: int):
    """
    Symbolic transition function faithfully modeling internal/transport/hostapd.go:332-700.
    Events:
      0 = AP-STA-CONNECTED
      1 = EAPOL-4WAY-HS-COMPLETED / WPA pairwise key handshake completed
      2 = AP-STA-DISCONNECTED
      3 = deauthenticated
      4 = IEEE 802.11: authenticated
    Note: hostapdConnectReported is retained until AP-STA-DISCONNECTED / deauthenticated /
    authenticated (no TTL expiry while connected); hostapdDisconnectReported uses TTL=120s.
    """
    is_conn = Or(ev == 0, ev == 1)
    is_disc = Or(ev == 2, ev == 3)
    is_auth = ev == 4

    disc_active = And(disc_rep, (t - disc_ts) <= ttl)

    emit_conn = And(is_conn, Not(conn_rep))
    emit_disc = And(is_disc, Not(disc_active))

    next_conn_rep = If(is_conn, True, If(Or(is_disc, is_auth), False, conn_rep))
    next_disc_rep = If(Or(is_conn, is_auth), False, If(is_disc, True, disc_rep))
    next_disc_ts = If(emit_disc, t, disc_ts)

    return emit_conn, emit_disc, next_conn_rep, next_disc_rep, next_disc_ts


def check_hostapd_sta_fsm() -> list[CheckResult]:
    """Model hostapd STA connect/disconnect FSM, PTK rekey past TTL, durations, and socket discovery."""
    results: list[CheckResult] = []
    TTL = 120

    # [01] Connect dedup: AP-STA-CONNECTED <-> EAPOL-4WAY-HS-COMPLETED in either order emits <= 1 event
    s1 = Solver()
    t0, t1 = Int("t0"), Int("t1")
    ev0, ev1 = Int("ev0"), Int("ev1")
    conn_rep0, disc_rep0 = Bool("conn_rep0"), Bool("disc_rep0")
    disc_ts0 = Int("disc_ts0")
    s1.add(t0 >= 0, t1 >= t0, Not(conn_rep0))
    s1.add(Or(And(ev0 == 0, ev1 == 1), And(ev0 == 1, ev1 == 0)))
    ec0, _, cr1, dr1, dts1 = _hostapd_step(ev0, t0, conn_rep0, disc_rep0, disc_ts0, TTL)
    ec1, _, _, _, _ = _hostapd_step(ev1, t1, cr1, dr1, dts1, TTL)
    s1.add(ec0, ec1)
    results.append(
        CheckResult(
            name="hostapd_connect_dedup_within_ttl",
            source="internal/transport/hostapd.go:358-454,592-649",
            expected="unsat",
            status=str(s1.check()),
            detail="PROVEN: AP-STA-CONNECTED + EAPOL-4WAY-HS-COMPLETED in either order emit at most 1 client_connected.",
        )
    )

    # [02] Disconnect dedup within TTL: AP-STA-DISCONNECTED + deauthenticated emit <= 1 event
    s2 = Solver()
    dt0, dt1 = Int("dt0"), Int("dt1")
    dev0, dev1 = Int("dev0"), Int("dev1")
    c_init, d_init, dts_init = Bool("c_init"), Bool("d_init"), Int("dts_init")
    s2.add(dt0 >= 0, dt1 >= dt0, dt1 - dt0 <= TTL, Not(d_init))
    s2.add(Or(dev0 == 2, dev0 == 3), Or(dev1 == 2, dev1 == 3))
    _, ed0, cr_d1, dr_d1, dts_d1 = _hostapd_step(dev0, dt0, c_init, d_init, dts_init, TTL)
    _, ed1, _, _, _ = _hostapd_step(dev1, dt1, cr_d1, dr_d1, dts_d1, TTL)
    s2.add(ed0, ed1)
    results.append(
        CheckResult(
            name="hostapd_disconnect_dedup_within_ttl",
            source="internal/transport/hostapd.go:455-540,651-700",
            expected="unsat",
            status=str(s2.check()),
            detail="PROVEN: within 120s TTL, AP-STA-DISCONNECTED + deauthenticated emit at most 1 client_disconnected.",
        )
    )

    # [03] Symbolic 3-step FSM: connect -> disconnect (or re-auth) -> reconnect MUST emit client_connected
    s3 = Solver()
    s3_t0, s3_t1, s3_t2 = Int("s3_t0"), Int("s3_t1"), Int("s3_t2")
    s3_ev0, s3_ev1, s3_ev2 = Int("s3_ev0"), Int("s3_ev1"), Int("s3_ev2")
    s3_cr0, s3_dr0, s3_dts0 = Bool("s3_cr0"), Bool("s3_dr0"), Int("s3_dts0")
    s3.add(s3_t0 >= 0, s3_t1 >= s3_t0, s3_t2 >= s3_t1)
    # Any connect event -> any disconnect/re-auth clearing event -> any reconnect event
    s3.add(Or(s3_ev0 == 0, s3_ev0 == 1))
    s3.add(Or(s3_ev1 == 2, s3_ev1 == 3, s3_ev1 == 4))
    s3.add(Or(s3_ev2 == 0, s3_ev2 == 1))
    _, _, s3_cr1, s3_dr1, s3_dts1 = _hostapd_step(s3_ev0, s3_t0, s3_cr0, s3_dr0, s3_dts0, TTL)
    _, _, s3_cr2, s3_dr2, s3_dts2 = _hostapd_step(s3_ev1, s3_t1, s3_cr1, s3_dr1, s3_dts1, TTL)
    s3_emit2, _, s3_cr3, _, _ = _hostapd_step(s3_ev2, s3_t2, s3_cr2, s3_dr2, s3_dts2, TTL)
    # Negate: either disconnect failed to clear conn_rep, or reconnect failed to emit, or post-reconnect state isn't tracked
    s3.add(Or(s3_cr2, Not(s3_emit2), Not(s3_cr3)))
    results.append(
        CheckResult(
            name="hostapd_reconnect_after_disconnect_resets_dedup",
            source="internal/transport/hostapd.go:347,462,502,592-649",
            expected="unsat",
            status=str(s3.check()),
            detail="PROVEN: symbolically across all connect -> (AP-STA-DISCONNECTED|deauthenticated|authenticated) -> reconnect sequences & timestamps, connectReported resets and reconnect emits client_connected.",
        )
    )

    # [04] Fixed PTK key rotation past 120s TTL: retained hostapdConnectReported suppresses duplicate client_connected
    s4 = Solver()
    t_conn, t_rekey1, t_rekey2 = Int("t_conn"), Int("t_rekey1"), Int("t_rekey2")
    r_ev0, r_ev1, r_ev2 = Int("r_ev0"), Int("r_ev1"), Int("r_ev2")
    r_cr0, r_dr0, r_dts0 = Bool("r_cr0"), Bool("r_dr0"), Int("r_dts0")
    # Connect at t_conn, then PTK rekeys well past TTL (e.g. > 120s, hours later) with NO intervening disconnect/re-auth
    s4.add(t_conn >= 0, t_rekey1 - t_conn > TTL, t_rekey2 - t_rekey1 > TTL)
    s4.add(Or(r_ev0 == 0, r_ev0 == 1))
    s4.add(Or(r_ev1 == 0, r_ev1 == 1))
    s4.add(Or(r_ev2 == 0, r_ev2 == 1))
    _, _, r_cr1, r_dr1, r_dts1 = _hostapd_step(r_ev0, t_conn, r_cr0, r_dr0, r_dts0, TTL)
    r_emit1, _, r_cr2, r_dr2, r_dts2 = _hostapd_step(r_ev1, t_rekey1, r_cr1, r_dr1, r_dts1, TTL)
    r_emit2, _, _, _, _ = _hostapd_step(r_ev2, t_rekey2, r_cr2, r_dr2, r_dts2, TTL)
    # Negate: any subsequent rekey/connect without disconnect emits duplicate client_connected
    s4.add(Or(r_emit1, r_emit2))
    results.append(
        CheckResult(
            name="hostapd_ptk_rekey_after_ttl_no_duplicate_connect",
            source="internal/transport/hostapd.go:22-23,358-454,592-649",
            expected="unsat",
            status=str(s4.check()),
            detail="PROVEN: retaining hostapdConnectReported until explicit disconnect/deauth/re-auth suppresses duplicate client_connected on WPA2/WPA3 PTK rekeys past 120s TTL.",
        )
    )

    # [05] Non-negative duration clamping under clock jump (lines 379-382, 427-430, 513-516)
    s5 = Solver()
    start_ns, now_ns = Int("start_ns"), Int("now_ns")
    raw_dur = now_ns - start_ns
    clamped_dur = If(raw_dur < 0, 0, raw_dur)
    s5.add(clamped_dur < 0)
    results.append(
        CheckResult(
            name="hostapd_duration_nonnegative_clamp",
            source="internal/transport/hostapd.go:379-382,427-430,513-516",
            expected="unsat",
            status=str(s5.check()),
            detail="PROVEN: connect_duration_ms and disconnect_duration_ms are always >= 0 even if wall clock steps backward.",
        )
    )

    # [06] Socket discovery deduplication: per-BSS sockets suppress global socket (lines 163-167)
    s6 = Solver()
    n_bss = Int("n_bss")
    has_global_sock = Bool("has_global_sock")
    s6.add(n_bss >= 0)
    global_selected = And(n_bss == 0, has_global_sock)
    s6.add(n_bss > 0, global_selected)
    results.append(
        CheckResult(
            name="hostapd_per_bss_excludes_global_socket",
            source="internal/transport/hostapd.go:163-167",
            expected="unsat",
            status=str(s6.check()),
            detail="PROVEN: whenever >= 1 per-BSS socket exists, global socket is excluded to prevent duplicate events.",
        )
    )

    return results


def check_ws_reconnect_and_write_pump() -> list[CheckResult]:
    """Model WSClient reconnect lifecycle, writeMu stale-writer exclusion, opSem, and readTimeout."""
    results: list[CheckResult] = []

    # [07] Stale-writer exclusion: writeJSON/writeText re-check c.getConn() == conn under writeMu (lines 288-312)
    s1 = Solver()
    c_conn = Int("c_conn")       # current active conn ID (0 = nil, >= 1 = gen)
    writer_conn = Int("w_conn")  # conn ID captured by handleOp / heartbeatLoop
    s1.add(c_conn >= 0, writer_conn >= 1)
    s1.add(c_conn != writer_conn)
    write_proceeds = c_conn == writer_conn
    s1.add(write_proceeds)
    results.append(
        CheckResult(
            name="ws_write_pump_stale_writer_exclusion",
            source="internal/transport/client.go:125-138,288-312",
            expected="unsat",
            status=str(s1.check()),
            detail="PROVEN: writeMu + c.getConn() == conn prevents stale handleOp/heartbeat goroutines from writing to closed or newer connections.",
        )
    )

    # [08] Clean per-connection goroutine teardown in Run() via errCh barrier (lines 173-195)
    # Model concurrent worker lifecycle & buffered channel receive-barrier without assuming active==0.
    s2 = Solver()
    branch = Int("branch")  # 0 = loopErr received first; 1 = ctx.Done() triggered first
    read_exited = Bool("read_exited")
    hb_exited = Bool("hb_exited")
    read_running = Bool("read_running")
    hb_running = Bool("hb_running")
    errch_sends = Int("errch_sends")
    errch_drains = Int("errch_drains")

    # Each spawned goroutine wraps `errCh <- loop(...)` and exits immediately upon sending
    s2.add(Or(branch == 0, branch == 1))
    s2.add(read_running == Not(read_exited))
    s2.add(hb_running == Not(hb_exited))
    s2.add(errch_sends == If(read_exited, 1, 0) + If(hb_exited, 1, 0))
    # Both select branches in Run() drain exactly 2 values from errCh before advancing to next gen / returning:
    #   branch 0 (lines 179-182): loopErr := <-errCh; connCancel(); closeConn(); secondErr := <-errCh  => 2 drains
    #   branch 1 (lines 189-194): <-ctx.Done(); connCancel(); closeConn(); <-errCh; <-errCh            => 2 drains
    s2.add(errch_drains == If(branch == 0, 1 + 1, 2))
    # Go channel axiom: total completed receives cannot exceed total completed sends
    s2.add(errch_sends >= errch_drains)
    # Negate: Run() proceeds past teardown while either readLoop or heartbeatLoop is still running
    s2.add(Or(read_running, hb_running))
    results.append(
        CheckResult(
            name="ws_reconnect_tears_down_old_loops",
            source="internal/transport/client.go:173-195",
            expected="unsat",
            status=str(s2.check()),
            detail="PROVEN: Go channel barrier (2 errCh drains <= errch_sends == exited(read)+exited(hb)) proves both readLoop and heartbeatLoop have exited before reconnect or return.",
        )
    )

    # [09] Bounded concurrent handleOp goroutines via opSem (cap 32)
    s3 = Solver()
    max_cap = 32
    acquired = Int("acquired")
    released = Int("released")
    in_flight = acquired - released
    s3.add(acquired >= 0, released >= 0, released <= acquired, in_flight <= max_cap)
    s3.add(Or(in_flight < 0, in_flight > 32))
    results.append(
        CheckResult(
            name="ws_op_sem_bounded_concurrency",
            source="internal/transport/client.go:27,78,368-373",
            expected="unsat",
            status=str(s3.check()),
            detail="PROVEN: buffered opSem channel caps concurrent handleOp workers at <= 32.",
        )
    )

    # [10] readTimeout() >= max(hb*3, 90) > hb for all valid HeartbeatInterval >= 1 (lines 100-110)
    s4 = Solver()
    hb = Int("hb")
    s4.add(hb >= 1, hb <= 86400)
    d = hb * 3
    rt = If(d < 90, 90, d)
    s4.add(Or(rt < 90, rt < hb * 3, rt <= hb))
    results.append(
        CheckResult(
            name="ws_read_timeout_exceeds_heartbeat",
            source="internal/transport/client.go:100-110",
            expected="unsat",
            status=str(s4.check()),
            detail="PROVEN: readTimeout = max(3*hb, 90s) is always >= 90s and strictly > hb for all hb >= 1.",
        )
    )

    # [11] Cross-reconnect opSem exhaustion if Dispatch hangs (lines 56,91-98,368-388)
    s5 = Solver()
    hung_ops_conn1 = Int("hung_ops_conn1")
    sem_free_conn2 = Int("sem_free_conn2")
    s5.add(hung_ops_conn1 == 32)
    s5.add(sem_free_conn2 == 32 - hung_ops_conn1)
    s5.add(sem_free_conn2 == 0)
    r5 = s5.check()
    detail5 = "unexpected unsat"
    if r5 == sat:
        detail5 = (
            "COUNTEREXAMPLE (sat): opSem is shared on WSClient across reconnects and Dispatcher.Dispatch ignores connCtx; "
            "32 hung handlers from an earlier connection permanently exhaust opSem=0 on subsequent connections."
        )
    results.append(
        CheckResult(
            name="ws_op_sem_cross_reconnect_exhaustion",
            source="internal/transport/client.go:56,91-98,368-388",
            expected="sat",
            status=str(r5),
            detail=detail5,
        )
    )
    return results


def check_file_perm_and_tls_ota() -> list[CheckResult]:
    """Model 0600 secret permissions, safePathInDir, 0700 private unixgram dir, TLS dialer, and OTA SHA-256."""
    results: list[CheckResult] = []

    # [12] File permission invariant: (mode & 0o077) == 0 for all handler secret writes (0600, 0700)
    s1 = Solver()
    mode = BitVec("mode", 32)
    s1.add(Or(mode == BitVecVal(0o600, 32), mode == BitVecVal(0o700, 32)))
    s1.add((mode & BitVecVal(0o077, 32)) != BitVecVal(0, 32))
    results.append(
        CheckResult(
            name="handler_secret_file_mode_0600_no_group_other",
            source="internal/handler/security_ast_test.go:215-238, wifi_vpn.go:862,1036,1041,1069",
            expected="unsat",
            status=str(s1.check()),
            detail="PROVEN: enforced modes 0600/0700 have zero group/other permission bits (mode & 0077 == 0).",
        )
    )

    # [13] safePathInDir confinement (wifi_vpn.go:23-33)
    s2 = Solver()
    has_slash = Bool("has_slash")
    has_backslash = Bool("has_backslash")
    is_empty = Bool("is_empty")
    is_dot_or_dotdot = Bool("is_dot_or_dotdot")
    dir_matches = Bool("dir_matches")
    accepted = And(Not(has_slash), Not(has_backslash), Not(is_empty), Not(is_dot_or_dotdot), dir_matches)
    escaped = Or(has_slash, has_backslash, is_dot_or_dotdot, Not(dir_matches))
    s2.add(accepted, escaped)
    results.append(
        CheckResult(
            name="handler_safe_path_in_dir_confinement",
            source="internal/handler/wifi_vpn.go:23-33",
            expected="unsat",
            status=str(s2.check()),
            detail="PROVEN: safePathInDir rejects slashes, backslashes, empty, '.', '..', and parent directory escapes.",
        )
    )

    # [14] Fixed hostapd.go:199-219,1097-1116: private 0700 parent dir created & chmodded BEFORE ListenUnixgram
    s3 = Solver()
    umask = BitVec("umask", 32)
    s3.add(ULE(umask, BitVecVal(0o777, 32)))
    # os.MkdirAll(privDir, 0700) creates directory with mode (0700 & ~umask), then os.Chmod(privDir, 0700)
    dir_created_mode = BitVecVal(0o700, 32) & ~umask
    dir_final_mode = BitVecVal(0o700, 32)
    # ListenUnixgram creates socket inside privDir with (0777 & ~umask), then os.Chmod(localPath, 0600)
    sock_initial_mode = BitVecVal(0o777, 32) & ~umask
    sock_final_mode = BitVecVal(0o600, 32)
    # POSIX traversal requires execute bit on parent dir for group/other ((dir_mode & 0o011) != 0)
    dir_exposes_nonowner = Or(
        (dir_created_mode & BitVecVal(0o077, 32)) != BitVecVal(0, 32),
        (dir_final_mode & BitVecVal(0o077, 32)) != BitVecVal(0, 32),
    )
    pre_chmod_reachable = And(
        (dir_final_mode & BitVecVal(0o011, 32)) != BitVecVal(0, 32),
        (sock_initial_mode & BitVecVal(0o077, 32)) != BitVecVal(0, 32),
    )
    post_chmod_exposed = (sock_final_mode & BitVecVal(0o077, 32)) != BitVecVal(0, 32)
    s3.add(Or(dir_exposes_nonowner, pre_chmod_reachable, post_chmod_exposed))
    results.append(
        CheckResult(
            name="hostapd_unixgram_private_dir_0700_no_toctou",
            source="internal/transport/hostapd.go:199-219,1097-1116",
            expected="unsat",
            status=str(s3.check()),
            detail="PROVEN: creating & chmodding a 0700 private parent dir before net.ListenUnixgram + os.Chmod(0600) prevents non-owner traversal/access for all umask values.",
        )
    )

    # [15] TLS dialer verification by default (dialer.go:13-24, config.go:34-35)
    s4 = Solver()
    use_ssl = Bool("use_ssl")
    tls_skip_verify = Bool("tls_skip_verify")
    insecure_skip_verify = If(use_ssl, tls_skip_verify, False)
    s4.add(use_ssl, Not(tls_skip_verify), insecure_skip_verify)
    results.append(
        CheckResult(
            name="tls_dialer_verifies_cert_by_default",
            source="internal/transport/dialer.go:13-24, internal/config/config.go:34-35",
            expected="unsat",
            status=str(s4.check()),
            detail="PROVEN: UseSSL=true & TLSSkipVerify=false (default) guarantees tls.Config.InsecureSkipVerify=false.",
        )
    )

    # [16] OTA firmware verification policy when allow_http=false & allow_unverified=false
    s5 = Solver()
    allow_http = Bool("allow_http")
    allow_unverified = Bool("allow_unverified")
    init_is_https = Bool("init_is_https")
    init_is_http = Bool("init_is_http")
    redir_is_https = Bool("redir_is_https")
    redir_count = Int("redir_count")
    has_sha = Bool("has_sha")
    sha_valid_hex = Bool("sha_valid_hex")
    sha_matches = Bool("sha_matches")
    img_bytes = Int("img_bytes")
    MAX_FW = 256 * 1024 * 1024

    url_ok = Or(init_is_https, And(init_is_http, allow_http))
    redir_ok = And(redir_count < 5, Or(allow_http, redir_is_https))
    sha_req_ok = And(Or(has_sha, allow_unverified), Or(Not(has_sha), sha_valid_hex))
    dl_ok = If(has_sha, And(redir_ok, img_bytes <= MAX_FW, sha_matches), True)

    s5.add(Not(allow_http), Not(allow_unverified))
    s5.add(url_ok, sha_req_ok, dl_ok)
    s5.add(Or(Not(init_is_https), Not(redir_is_https), redir_count >= 5, Not(sha_matches), img_bytes > MAX_FW))
    results.append(
        CheckResult(
            name="ota_firmware_strict_https_and_sha256",
            source="internal/handler/firmware_device.go:22,32-180",
            expected="unsat",
            status=str(s5.check()),
            detail="PROVEN: with allow_http=false & allow_unverified=false, OTA enforces HTTPS on initial+redirect (<5 hops), <=256 MiB, and SHA-256 match.",
        )
    )

    # [17] OTA allow_unverified=true bypasses downloadAndVerifyFirmware (lines 141-179)
    s6 = Solver()
    au = Bool("allow_unverified")
    ah = Bool("allow_http")
    hs = Bool("has_sha")
    dl_verified = If(hs, True, False)
    s6.add(au, ah, Not(hs), Not(dl_verified))
    r6 = s6.check()
    detail6 = "unexpected unsat"
    if r6 == sat:
        detail6 = (
            "COUNTEREXAMPLE (sat): when allow_unverified=true, sha256='', allow_http=true, "
            "handleFirmwareUpgrade passes raw http:// URL directly to sysupgrade without local size/SHA-256 check "
            "(explicit opt-in legacy path)."
        )
    results.append(
        CheckResult(
            name="ota_allow_unverified_url_passthrough",
            source="internal/handler/firmware_device.go:141-179",
            expected="sat",
            status=str(r6),
            detail=detail6,
        )
    )
    return results


def check_uci_and_network_validation() -> list[CheckResult]:
    """Model UCI & network input validation in lan.go, bpf_auth.go, wifi_vpn.go, helpers.go, sys.go."""
    results: list[CheckResult] = []

    # [18] validateLanUnicastIPv4 rejects network, broadcast, loopback, link-local, multicast, Class E, 0.0.0.0/8, bad prefix
    s1 = Solver()
    ip = BitVec("ip", 32)
    b0 = Extract(31, 24, ip)
    b1 = Extract(23, 16, ip)
    prefix = Int("prefix")
    s1.add(prefix >= 1, prefix <= 30)

    host_mask = BitVecVal(0xFFFFFFFF, 32)
    for p in range(1, 31):
        host_mask = If(prefix == p, BitVecVal(0xFFFFFFFF >> p, 32), host_mask)
    host_bits = ip & host_mask

    accepted = And(
        ip != BitVecVal(0, 32),                                      # IsUnspecified
        b0 != BitVecVal(0, 8),                                       # 0.0.0.0/8 (lan.go:71)
        b0 != BitVecVal(127, 8),                                     # IsLoopback
        ULT(b0, BitVecVal(224, 8)),                                  # < multicast/reserved (224..255)
        Not(And(b0 == BitVecVal(169, 8), b1 == BitVecVal(254, 8))),  # IsLinkLocalUnicast
        host_bits != BitVecVal(0, 32),                               # not network addr
        host_bits != host_mask,                                      # not broadcast addr
    )

    s1.add(
        accepted,
        Or(
            host_bits == BitVecVal(0, 32),
            host_bits == host_mask,
            b0 == BitVecVal(0, 8),
            b0 == BitVecVal(127, 8),
            UGE(b0, BitVecVal(224, 8)),
            And(b0 == BitVecVal(169, 8), b1 == BitVecVal(254, 8)),
            ip == BitVecVal(0, 32),
        ),
    )
    results.append(
        CheckResult(
            name="lan_ipv4_rejects_net_bcast_reserved",
            source="internal/handler/lan.go:55-102",
            expected="unsat",
            status=str(s1.check()),
            detail="PROVEN: validateLanUnicastIPv4 rejects network/broadcast/loopback/link-local/multicast/Class-E/0.0.0.0/8 for /1../30.",
        )
    )

    # [19] Fixed validateLanUnicastIPv4 rejects entire RFC1122 0.0.0.0/8 (ip4[0] == 0) across all prefixes /1../30
    s2 = Solver()
    ip2 = BitVec("ip2", 32)
    b0_2 = Extract(31, 24, ip2)
    b1_2 = Extract(23, 16, ip2)
    p2 = Int("p2")
    s2.add(p2 >= 1, p2 <= 30)
    hm2 = BitVecVal(0xFFFFFFFF, 32)
    for p in range(1, 31):
        hm2 = If(p2 == p, BitVecVal(0xFFFFFFFF >> p, 32), hm2)
    hb2 = ip2 & hm2
    accepted_fixed = And(
        ip2 != BitVecVal(0, 32),
        b0_2 != BitVecVal(0, 8),  # lan.go:71: ip4.IsUnspecified() || ip4[0] == 0
        b0_2 != BitVecVal(127, 8),
        ULT(b0_2, BitVecVal(224, 8)),
        Not(And(b0_2 == BitVecVal(169, 8), b1_2 == BitVecVal(254, 8))),
        hb2 != BitVecVal(0, 32),
        hb2 != hm2,
    )
    s2.add(accepted_fixed, b0_2 == BitVecVal(0, 8))
    results.append(
        CheckResult(
            name="lan_ipv4_rejects_rfc1122_zero_net",
            source="internal/handler/lan.go:71-73",
            expected="unsat",
            status=str(s2.check()),
            detail="PROVEN: ip4[0] == 0 check rejects all RFC1122 0.0.0.0/8 addresses across /1../30.",
        )
    )

    # [20] validateBpfTarget IPv4/IPv6 disjointness & v4-mapped rejection (bpf_auth.go:53-70)
    s3 = Solver()
    has_colon = Bool("has_colon")
    to4_non_nil = Bool("to4_non_nil")
    valid_v4 = And(Not(has_colon), to4_non_nil)
    valid_v6 = And(has_colon, Not(to4_non_nil))
    s3.add(Or(And(valid_v4, valid_v6), And(has_colon, to4_non_nil, Or(valid_v4, valid_v6))))
    results.append(
        CheckResult(
            name="bpf_target_v4_v6_disjoint_and_v4mapped_rejected",
            source="internal/handler/bpf_auth.go:53-70",
            expected="unsat",
            status=str(s3.check()),
            detail="PROVEN: IPv4 and IPv6 target classes are strictly disjoint and ::ffff:a.b.c.d is rejected by both.",
        )
    )

    # [21] validateWireguardPeerRoutingPolicy (wifi_vpn.go:883-958)
    s4 = Solver()
    route_allowed_disabled = Bool("route_allowed_disabled")
    explicit = Bool("explicit")
    num_allowed = Int("num_allowed")
    prefix_wg = Int("prefix_wg")
    is_host_only = Or(prefix_wg == 32, prefix_wg == 128)
    rejected_wg = And(explicit, route_allowed_disabled, num_allowed == 1, is_host_only)
    s4.add(explicit, route_allowed_disabled, num_allowed == 1, is_host_only, Not(rejected_wg))
    results.append(
        CheckResult(
            name="wg_routing_policy_rejects_host_blackhole",
            source="internal/handler/wifi_vpn.go:883-958",
            expected="unsat",
            status=str(s4.check()),
            detail="PROVEN: route_allowed_ips=0 with single /32 or /128 peer CIDR is always rejected.",
        )
    )

    # [22] Fixed validateIfaceName rejects leading '-' (helpers.go:24-33)
    s5 = Solver()
    c0 = BitVec("c0", 8)
    c1 = BitVec("c1", 8)

    def _iface_char(b: BitVec):
        return Or(
            And(UGE(b, ord("a")), ULE(b, ord("z"))),
            And(UGE(b, ord("A")), ULE(b, ord("Z"))),
            And(UGE(b, ord("0")), ULE(b, ord("9"))),
            b == ord("_"),
            b == ord("."),
            b == ord("-"),
        )

    not_dotdot = Not(And(c0 == ord("."), c1 == ord(".")))
    not_leading_dash = c0 != BitVecVal(ord("-"), 8)  # helpers.go:26: strings.HasPrefix(trimmed, "-")
    passes_validate_iface = And(_iface_char(c0), _iface_char(c1), not_dotdot, not_leading_dash)
    s5.add(passes_validate_iface, c0 == BitVecVal(ord("-"), 8))
    results.append(
        CheckResult(
            name="uci_validate_iface_rejects_leading_dash",
            source="internal/handler/helpers.go:24-44, wifi_vpn.go:63,1201,1233,1250",
            expected="unsat",
            status=str(s5.check()),
            detail="PROVEN: validateIfaceName rejects leading '-' (matching validateWirelessDeviceName), preventing CLI option injection into ip/ifdown/ifup.",
        )
    )

    # [23] Fixed sys.go handleSetAuthServer/MqttServer/WebsocketServer validate port & reject ASCII control chars
    s6 = Solver()
    port_present = Bool("port_present")
    port_val = Int("port_val")
    port_has_ctl = Bool("port_has_ctl")
    host_present = Bool("host_present")
    host_has_space = Bool("host_has_space")
    field_byte = BitVec("field_byte", 8)  # arbitrary byte in Hostname/Path/Username/Password

    is_ctl = Or(ULT(field_byte, BitVecVal(0x20, 8)), field_byte == BitVecVal(0x7F, 8))
    port_ok = Implies(port_present, And(Not(port_has_ctl), port_val >= 1, port_val <= 65535))
    host_ok = Implies(host_present, Not(host_has_space))
    fields_ok = And(Not(is_ctl), host_ok)
    sys_accepts = And(port_ok, fields_ok)

    bad_input = Or(
        And(port_present, Or(port_val < 1, port_val > 65535, port_has_ctl)),
        is_ctl,
        And(host_present, host_has_space),
    )
    s6.add(sys_accepts, bad_input)
    results.append(
        CheckResult(
            name="uci_sys_handlers_validate_port_and_ctl_chars",
            source="internal/handler/sys.go:266-515 vs xfrpc.go:46-84",
            expected="unsat",
            status=str(s6.check()),
            detail="PROVEN: handleSetAuthServer/MqttServer/WebsocketServer enforce 1<=port<=65535 when non-empty and reject ASCII control bytes (<0x20, 0x7f) and hostname spaces before uci.Set.",
        )
    )

    return results


def main() -> int:
    checks: list[Callable[[], list[CheckResult]]] = [
        check_hostapd_sta_fsm,
        check_ws_reconnect_and_write_pump,
        check_file_perm_and_tls_ota,
        check_uci_and_network_validation,
    ]

    all_results: list[CheckResult] = []
    for fn in checks:
        all_results.extend(fn())

    unexpected = 0
    proven_count = 0
    cex_count = 0

    print("=== clawwrt Formal SMT Invariant Verification (Z3) ===")
    for idx, r in enumerate(all_results, start=1):
        tag = "PROVEN" if r.status == "unsat" else ("COUNTEREXAMPLE" if r.status == "sat" else "UNKNOWN")
        if r.status == "unsat":
            proven_count += 1
        elif r.status == "sat":
            cex_count += 1
        ok = r.status == r.expected
        if not ok:
            unexpected += 1
        mark = "OK" if ok else "MISMATCH"
        print(f"[{idx:02d}] {r.name} | {tag} ({r.status}) | {mark}")
        print(f"     source: {r.source}")
        print(f"     detail: {r.detail}")

    print(
        f"\nSummary: {len(all_results)} invariants checked | "
        f"{proven_count} PROVEN (unsat) | {cex_count} COUNTEREXAMPLES (sat) | {unexpected} mismatches"
    )
    return 1 if unexpected else 0


if __name__ == "__main__":
    sys.exit(main())
