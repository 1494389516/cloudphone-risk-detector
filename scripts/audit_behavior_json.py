#!/usr/bin/env python3
"""Audit one CloudPhoneRiskKit v2 recording locally. Exit 1 on invalid data."""

import argparse
from bisect import bisect_left, bisect_right
import json
import math
from pathlib import Path
import statistics as st


TOUCH = ("timestamp", "x", "y", "force", "maxForce", "majorRadius", "radiusTolerance")
VECTORS = ("acceleration", "rotation", "gravity")
MOTION = ("timestamp",) + tuple(name + axis for name in VECTORS for axis in "XYZ")
PRE, POST = 0.050, 0.150
EPS = 1e-9  # seconds, for inclusive boundaries in floating-point uptime


def check(condition, message):
    if not condition:
        raise ValueError(message)


def number(value):
    return type(value) in (int, float) and math.isfinite(value)


def validate_values(value, path="$"):
    if isinstance(value, dict):
        for key, child in value.items():
            validate_values(child, f"{path}.{key}")
    elif isinstance(value, list):
        for index, child in enumerate(value):
            validate_values(child, f"{path}[{index}]")
    elif value is None or (type(value) is float and not math.isfinite(value)):
        raise ValueError(f"{path}: null/NaN/Infinity")


def metadata(data):
    check(isinstance(data, dict), "JSON 顶层应为对象")
    validate_values(data)
    for key in ("recordingID", "deviceCode", "hardwareMachine", "systemVersion", "label",
                "interfaceOrientation", "clockSource"):
        check(isinstance(data.get(key), str) and data[key].strip(), f"{key} 缺失或为空")
    for key in ("schemaVersion", "sessionStartWallTimeMs", "sessionStartMonotonicNs", "targetImuHz"):
        check(type(data.get(key)) is int and data[key] >= 0, f"{key} 缺失或非法")
    for key in ("screenWidth", "screenHeight", "screenScale", "startedAt", "endedAt"):
        check(number(data.get(key)) and data[key] >= 0, f"{key} 缺失或非法")
    check(data["schemaVersion"] == 2, "仅支持 schemaVersion=2")
    check(data["targetImuHz"] == 60, "targetImuHz 必须为 60")
    check(data["clockSource"] == "systemUptime", "clockSource 必须为 systemUptime")
    check(data["sessionStartWallTimeMs"] > 0, "审计时间无效")
    check(abs(data["sessionStartMonotonicNs"] / 1e9 - data["startedAt"]) <= EPS,
          "单调起点与 startedAt 不一致")
    check(data["endedAt"] > data["startedAt"], "会话时长无效")
    check(min(data[k] for k in ("screenWidth", "screenHeight", "screenScale")) > 0, "屏幕参数为零")
    check(data["interfaceOrientation"] in ("portrait", "portraitUpsideDown", "landscapeLeft", "landscapeRight"),
          "interfaceOrientation 无效")
    check(data["label"] in ("human", "auto_clicker", "script_replay", "remote_control"), "label 无效")
    check(data.get("isTruncated") is False, "isTruncated 缺失或录制已截断")
    if "collectionMode" in data:
        check(data["collectionMode"] in ("guided", "free"), "collectionMode 无效")


def samples(data, name, fields):
    rows = data.get(name)
    check(isinstance(rows, list) and rows, f"{name} 缺失或为空")
    nonzero = set()
    for i, row in enumerate(rows):
        check(isinstance(row, dict), f"{name}[{i}] 应为对象")
        for key in fields:
            if not number(row.get(key)):
                raise ValueError(f"{name}[{i}].{key} 缺失或非数值")
            if row[key]:
                nonzero.add(key)
    zeros = [key for key in fields if key not in nonzero]
    if zeros:
        print(f"WARN {name} 全 0 字段: {', '.join(zeros)}")
    return rows


def strokes(touches, end):
    active, seen, spans, begins = {}, set(), [], []
    for i, row in enumerate(touches):
        tid, phase, t = row.get("touchId"), row.get("phase"), row["timestamp"]
        check(type(tid) is int and tid >= 0, f"touches[{i}].touchId 非法")
        check(phase in ("began", "moved", "ended", "cancelled"), f"touches[{i}].phase 非法")
        if phase == "began":
            check(tid not in seen, f"重复 began: touchId={tid}")
            seen.add(tid)
            begins.append((t, tid))
            active[tid] = (t, t)
        else:
            check(tid in active, f"缺少 began: touchId={tid}")
            start, last = active[tid]
            check(t >= last, f"触摸时间倒退: touchId={tid}")
            if phase == "moved":
                active[tid] = (start, t)
            else:
                spans.append((start - PRE, t + POST))
                del active[tid]
    if active:
        print(f"WARN 会话末尾有 {len(active)} 条未结束轨迹，训练时排除")
        spans.extend((start - PRE, end + POST) for start, _ in active.values())
    return sorted(begins), sorted(spans)


def sampling(times):
    dt = [(b - a) * 1000 for a, b in zip(times, times[1:])]
    check(dt and min(dt) > 0, "IMU 帧不足、重复或时间倒退")
    hz = (len(times) - 1) / (times[-1] - times[0])
    p95 = sorted(dt)[math.ceil(0.95 * len(dt)) - 1]
    print(f"IMU Δt (ms): mean={st.mean(dt):.3f} P50={st.median(dt):.3f} "
          f"P95={p95:.3f} max={max(dt):.3f} 实测={hz:.2f} Hz")
    # Allow ±5% average rate, 1.5 periods at P95 and at most two periods per gap.
    if abs(hz - 60) > 3 or p95 > 25 or max(dt) > 1000 / 30 + 1e-6:
        print("WARN 采样偏离 60 Hz 或有抖动/掉帧")
    else:
        print("采样稳定，接近 60 Hz")


def alignment(touches, times):
    # Long touch-free intervals are expected. Compare each touch to its nearest frame.
    def distance(t):
        idx = bisect_left(times, t)
        return min(abs(t - times[j]) for j in (idx - 1, idx) if 0 <= j < len(times))

    first, last = min(touches), max(touches)
    overlaps = first <= times[-1] and last >= times[0]
    worst = max(map(distance, touches))
    print(f"单调秒 Touch=[{first:.6f}, {last:.6f}] IMU=[{times[0]:.6f}, {times[-1]:.6f}] "
          f"重合={overlaps} 最大最近帧偏差={1000 * worst:.3f} ms")
    check(worst <= 0.100 + EPS, "Touch 与最近 IMU 偏差超过 100 ms，检查时钟或掉帧")
    if not overlaps:
        print("WARN 两段时间未重合")


def quiet_indices(times, spans):
    # Merge overlapping finger contacts, including stationary holds without moved events.
    cursor = 0
    for start, end in spans:
        yield from range(cursor, bisect_left(times, start - EPS))
        cursor = max(cursor, bisect_right(times, end + EPS))
    yield from range(cursor, len(times))


def metrics(values, variance):
    if not values:
        return "无帧，SNR=N/A"
    power = st.mean(v * v for v in values)
    snr = "N/A"
    if variance and power > 0:
        ratio = power / variance
        snr = f"{ratio:.3g}× ({10 * math.log10(ratio):.2f} dB)"
    return f"peak={max(values):.5g} RMS={math.sqrt(power):.5g} SNR={snr}"


def vibration(motions, times, begins, spans, excluded):
    quiet = list(quiet_indices(times, spans))
    print(f"began={len(begins)} 窗口=[-50,+150] ms 静默帧={len(quiet)} "
          "SNR 估计=窗口 RMS² / 静默模长方差")
    channels = []
    for name, unit in (("acceleration", "g"), ("rotation", "rad/s")):
        norms = [math.hypot(*(row[name + a] for a in "XYZ")) for row in motions]
        variance = st.pvariance(norms[i] for i in quiet) if len(quiet) >= 2 else None
        if not variance:
            print(f"WARN {name} 静默样本不足或方差为零，SNR=N/A")
        else:
            print(f"{name} 静默方差={variance:.5g} ({unit})²")
        channels.append((name, unit, norms, variance))
    incomplete = usable = 0
    for t, tid in begins:
        start, end = t - PRE, t + POST
        lo, hi = bisect_left(times, start - EPS), bisect_right(times, end + EPS)
        edges = [start, *times[lo:hi], end]
        partial = (start < times[0] - EPS or end > times[-1] + EPS
                   or any(b - a > 0.025 + EPS for a, b in zip(edges, edges[1:])))
        incomplete += int(partial)
        usable += int(not partial and tid not in excluded)
        note = " 排除控制操作或未结束轨迹" if tid in excluded else ""
        print(f"touchId={tid} t={t:.6f} n={hi-lo}{note}" + (" WARN 窗口不完整" if partial else ""))
        for name, unit, norms, variance in channels:
            print(f"  {name} ({unit}) {metrics(norms[lo:hi], variance)}")
    print(f"完整窗口={len(begins) - incomplete}/{len(begins)} 可用窗口={usable}")
    check(usable, "没有完整的非控制操作 began 窗口")


def audit(data):
    metadata(data)
    touches = samples(data, "touches", TOUCH)
    motions = samples(data, "motions", MOTION)
    print(f"schema=v2 Touch={len(touches)} IMU={len(motions)} "
          f"时长={data['endedAt'] - data['startedAt']:.3f} s")
    times = [row["timestamp"] for row in motions]
    touch_times = [row["timestamp"] for row in touches]
    sampling(times)
    alignment(touch_times, times)
    check(min(times[0], min(touch_times)) >= data["startedAt"] - EPS
          and max(times[-1], max(touch_times)) <= data["endedAt"] + EPS, "事件超出会话时间")
    if max(times[0] - data["startedAt"], data["endedAt"] - times[-1]) > 0.1 + EPS:
        print("WARN 会话头尾 IMU 缺口超过 100 ms")
    check(any(row[key] for row in motions for key in MOTION[1:]), "IMU 三组向量全部为零")
    begins, spans = strokes(touches, data["endedAt"])
    completed = {r["touchId"] for r in touches if r["phase"] in ("ended", "cancelled")}
    excluded = {tid for _, tid in begins} - completed
    if "stopTouchId" in data:
        stop = data["stopTouchId"]
        check(type(stop) is int and any(r["touchId"] == stop and r["phase"] == "ended" for r in touches),
              "stopTouchId 未对应已结束的触点")
        excluded.add(stop)
    vibration(motions, times, begins, spans, excluded)
    check(any(row[key] for row in motions for key in MOTION[1:7]), "线加速度与角速度均为零，只有重力")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("file", type=Path)
    args = parser.parse_args()
    try:
        audit(json.loads(args.file.read_text(encoding="utf-8")))
    except (OSError, ValueError, ArithmeticError) as exc:
        print(f"ERROR {exc}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
