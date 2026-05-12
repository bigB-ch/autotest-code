#!/usr/bin/env python3
"""
pcap_analyzer.py — Wireshark 抓包分析工具 (tshark 后端)
========================================================
功能:
  - 支持 .pcap / .pcapng / .cap
  - 自定义关键字搜索（在协议解码树中搜索，支持大小写/正则）
  - 5G NAS (N1) 信令分析
  - NGAP (N2) 过程分析
  - HTTP / DNS 分析
  - 内置 5G NAS 关键字模板
  - 结果导出 (text / JSON / CSV)
  - 流量摘要统计
"""

import argparse
import csv
import json
import os
import re
import subprocess
import sys
from collections import Counter, defaultdict
from datetime import datetime

# ============================================================
# Configuration
# ============================================================

TSHARK_PATH = "D:/Wireshark/tshark.exe"

# ============================================================
# 5G NAS Message Type Lookup (keys as uppercase hex, e.g. "0x41")
# ============================================================

NAS_MSG_TYPES = {
    "0x41": "Registration Request",
    "0x42": "Registration Accept",
    "0x43": "Registration Complete",
    "0x44": "Registration Reject",
    "0x45": "Deregistration Request (UE Originated)",
    "0x46": "Deregistration Accept (UE Originated)",
    "0x47": "Deregistration Request (UE Terminated)",
    "0x48": "Deregistration Accept (UE Terminated)",
    "0x56": "Authentication Request",
    "0x57": "Authentication Response",
    "0x58": "Authentication Reject",
    "0x59": "Authentication Failure",
    "0x5A": "Authentication Result",
    "0x5B": "Identity Request",
    "0x5C": "Identity Response",
    "0x5D": "Security Mode Command",
    "0x5E": "Security Mode Complete",
    "0x5F": "Security Mode Reject",
    "0x62": "Service Request",
    "0x64": "Service Accept",
    "0x65": "Service Reject",
    "0x6E": "Configuration Update Command",
    "0x6F": "Configuration Update Complete",
    "0x7B": "UL NAS Transport",
    "0x7C": "DL NAS Transport",
    "0xC1": "PDU Session Establishment Request",
    "0xC2": "PDU Session Establishment Accept",
    "0xC3": "PDU Session Establishment Reject",
    "0xC4": "PDU Session Establishment Complete",
    "0xC5": "PDU Session Modification Request",
    "0xC6": "PDU Session Modification Accept",
    "0xC7": "PDU Session Modification Reject",
    "0xC8": "PDU Session Modification Complete",
    "0xC9": "PDU Session Release Request",
    "0xCA": "PDU Session Release Accept",
    "0xCB": "PDU Session Release Reject",
    "0xCC": "PDU Session Release Complete",
}

# ============================================================
# Built-in Keyword Templates
# ============================================================

NAS_TEMPLATES = {
    "registration": {
        "name": "5G Registration",
        "keywords": [
            "Registration Request", "Registration Accept",
            "Registration Complete", "Registration Reject",
        ],
    },
    "authentication": {
        "name": "5G Authentication",
        "keywords": [
            "Authentication Request", "Authentication Response",
            "Authentication Reject", "Authentication Failure",
            "Authentication Result",
        ],
    },
    "pdu_session": {
        "name": "PDU Session",
        "keywords": [
            "PDU Session Establishment Request",
            "PDU Session Establishment Accept",
            "PDU Session Establishment Reject",
            "PDU Session Establishment Complete",
            "PDU Session Modification Request",
            "PDU Session Release Request",
        ],
    },
    "security": {
        "name": "Security & Identity",
        "keywords": [
            "Security Mode Command", "Security Mode Complete",
            "Identity Request", "Identity Response",
        ],
    },
    "service": {
        "name": "Service Procedures",
        "keywords": [
            "Service Request", "Service Accept", "Service Reject",
        ],
    },
    "deregistration": {
        "name": "Deregistration",
        "keywords": [
            "Deregistration Request", "Deregistration Accept",
        ],
    },
}

# ============================================================
# Helpers
# ============================================================

def tshark_version():
    try:
        r = subprocess.run(
            [TSHARK_PATH, "--version"], capture_output=True, text=True, timeout=10,
        )
        m = re.search(r"TShark\s+\(Wireshark\)\s+(\d+)\.(\d+)", r.stdout)
        if m:
            return int(m.group(1)), int(m.group(2))
    except Exception:
        pass
    return None


def _run(args, filepath, timeout=300):
    """Run tshark -r filepath + args. Returns (stdout, stderr)."""
    cmd = [TSHARK_PATH, "-r", filepath] + args
    try:
        p = subprocess.run(
            cmd, capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=timeout,
        )
        return p.stdout, p.stderr
    except subprocess.TimeoutExpired:
        print(f"[!] tshark 超时 (>{timeout}s)，文件可能过大", file=sys.stderr)
        return "", "timeout"
    except FileNotFoundError:
        print(f"[!] 找不到 tshark: {TSHARK_PATH}", file=sys.stderr)
        sys.exit(1)


def _popen(args, filepath):
    """Return a Popen object for streaming tshark output."""
    cmd = [TSHARK_PATH, "-r", filepath] + args
    return subprocess.Popen(
        cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace",
    )


def _serialize(obj):
    if isinstance(obj, dict):
        return {k: _serialize(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [_serialize(v) for v in obj]
    elif isinstance(obj, (bytes, bytearray)):
        return obj.hex()
    elif isinstance(obj, set):
        return list(obj)
    elif not isinstance(obj, (str, int, float, bool, type(None))):
        return str(obj)
    return obj


def _csv_safe(v):
    if isinstance(v, (bytes, bytearray)):
        return v.hex()
    if isinstance(v, (dict, list)):
        return json.dumps(_serialize(v), ensure_ascii=False)
    if not isinstance(v, (str, int, float)):
        return str(v)
    return v


def _lookup_nas_type(val):
    """Convert a tshark decimal value (e.g. "65" or "76") to a human-readable name."""
    if not val:
        return ""
    # Handle comma-separated (multiple NAS messages per packet)
    parts = val.split(",")
    names = []
    for p in parts:
        p = p.strip()
        if not p:
            continue
        try:
            dec = int(p)
            key = f"0x{dec:02X}"
            names.append(NAS_MSG_TYPES.get(key, f"{key} ({p})"))
        except ValueError:
            names.append(p)
    return ", ".join(names)


# ============================================================
# Core Analyzer
# ============================================================

class PcapAnalyzer:
    """Wireshark 抓包分析器 (tshark 后端)"""

    def __init__(self, filepath):
        self.filepath = filepath
        self._packet_count = 0
        if not os.path.exists(filepath):
            raise FileNotFoundError(f"文件不存在: {filepath}")
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".pcap", ".pcapng", ".cap"):
            print(f"[!] 警告: 扩展名 '{ext}' 非标准格式")

    # ----- packet count ---------------------------------------------------

    def _count(self):
        if self._packet_count:
            return self._packet_count
        out, _ = _run(["-T", "fields", "-e", "frame.number"], self.filepath)
        lines = [l for l in out.strip().split("\n") if l.strip()]
        self._packet_count = len(lines)
        return self._packet_count

    # ----- protocol distribution -----------------------------------------

    def proto_distribution(self):
        """Return Counter of highest-layer protocol per packet."""
        out, _ = _run(["-T", "fields", "-e", "frame.protocols"], self.filepath)
        c = Counter()
        for line in out.strip().split("\n"):
            protos = line.strip()
            if not protos:
                continue
            layers = protos.split(":")
            if layers:
                c[layers[-1]] += 1
        return c

    # ----- proto filter helper -------------------------------------------

    @staticmethod
    def _proto_df(proto):
        return {"tcp": "tcp", "udp": "udp", "http": "http",
                "dns": "dns", "nas": "nas-5gs or ngap"}.get(proto, "")

    # ----- keyword search (verbose protocol tree) ------------------------
    #
    # Uses `tshark -V` to get the full decoded protocol tree as text,
    # then searches for keywords within that text.  This finds keywords
    # in *decoded* protocol fields (e.g. "Registration Request" in NAS),
    # not just in raw packet bytes.
    #
    # To handle large captures efficiently:
    #   - apply an optional -Y display-filter before -V to limit scope
    #   - stream output line-by-line instead of loading all at once

    def search_keywords(self, keywords, case_sensitive=False,
                        proto=None, use_regex=False):
        """Search decoded protocol tree for keywords.  Returns list of dicts."""
        # Build tshark command
        cmd_args = []
        if proto and proto != "all":
            df = self._proto_df(proto)
            if df:
                cmd_args += ["-Y", df]
        cmd_args += ["-V"]

        proc = _popen(cmd_args, self.filepath)

        # Compile patterns
        flags = 0 if case_sensitive else re.IGNORECASE
        if use_regex:
            patterns = []
            for kw in keywords:
                try:
                    patterns.append(re.compile(kw, flags))
                except re.error as e:
                    print(f"[!] 正则错误: {kw} -> {e}", file=sys.stderr)
                    patterns.append(None)
        else:
            patterns = [kw for kw in keywords]

        matches = []
        pkt_lines = []

        def _check_pkt():
            """Search current accumulated packet lines for keywords."""
            if not pkt_lines:
                return
            text = "".join(pkt_lines)
            search_in = text if case_sensitive else text.lower()

            # Extract frame number
            fm = re.match(r"Frame\s+(\d+):", pkt_lines[0])
            frame_num = int(fm.group(1)) if fm else 0

            # Extract IPs
            src_ip = ""
            dst_ip = ""
            for line in pkt_lines:
                sm = re.search(r"Source\s+(?:Address|Port):\s*([\d.]+)", line, re.I)
                if sm:
                    src_ip = sm.group(1)
                dm = re.search(r"Destination\s+(?:Address|Port):\s*([\d.]+)", line, re.I)
                if dm:
                    dst_ip = dm.group(1)

            def _find_context(text, kw, case_sensitive, window=60):
                """Extract a snippet around keyword occurrence."""
                if not case_sensitive:
                    pos = text.lower().find(kw.lower())
                else:
                    pos = text.find(kw)
                if pos < 0:
                    return ""
                start = max(0, pos - window)
                end = min(len(text), pos + len(kw) + window)
                return text[start:end].replace("\n", " ").strip()

            for kw, pat in zip(keywords, patterns):
                if pat is None:
                    continue
                if use_regex:
                    m = pat.search(text)
                    if not m:
                        continue
                    matched = pat.pattern
                    ctx = text[max(0, m.start()-60):m.end()+60].replace("\n"," ").strip()
                else:
                    test_kw = kw if case_sensitive else kw.lower()
                    test_in = text if case_sensitive else text.lower()
                    if test_kw not in test_in:
                        continue
                    matched = kw
                    ctx = _find_context(text, kw, case_sensitive)

                proto_line = ""
                for line in pkt_lines:
                    if "Protocols in frame:" in line:
                        proto_line = line.split(":")[-1].strip()
                        break

                matches.append({
                    "index": frame_num,
                    "keyword": matched,
                    "context": ctx[:300],
                    "protocols": proto_line,
                    "src": src_ip,
                    "dst": dst_ip,
                })
                break  # one entry per packet

        # Stream the output
        for line in proc.stdout:
            if re.match(r"Frame\s+\d+:", line):
                _check_pkt()
                pkt_lines = [line]
            elif pkt_lines is not None:
                pkt_lines.append(line)

        _check_pkt()  # last packet
        proc.stdout.close()
        proc.wait()

        return matches

    # ----- 5G NAS (N1) ---------------------------------------------------

    def analyze_5g_nas(self):
        """Extract 5G NAS messages.  Returns list of dicts."""
        out, _ = _run([
            "-Y", "nas-5gs",
            "-T", "fields", "-E", "separator=|",
            "-e", "frame.number",
            "-e", "frame.time",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "nas_5gs.epd",
            "-e", "nas_5gs.mm.message_type",
            "-e", "nas_5gs.sm.message_type",
            "-e", "nas_5gs.pdu_session_id",
            "-e", "nas_5gs.proc_trans_id",
            "-e", "_ws.col.Info",
        ], self.filepath)

        msgs = []
        for line in out.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split("|")
            mm_type_raw = parts[5] if len(parts) > 5 else ""
            sm_type_raw = parts[6] if len(parts) > 6 else ""
            entry = {
                "index": int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0,
                "time": parts[1] if len(parts) > 1 else "",
                "src": parts[2] if len(parts) > 2 else "",
                "dst": parts[3] if len(parts) > 3 else "",
                "epd": parts[4] if len(parts) > 4 else "",
                "mm_type_raw": mm_type_raw,
                "sm_type_raw": sm_type_raw,
                "msg_name": _lookup_nas_type(mm_type_raw or sm_type_raw),
                "pdu_session_id": parts[7] if len(parts) > 7 else "",
                "proc_trans_id": parts[8] if len(parts) > 8 else "",
                "info": parts[9] if len(parts) > 9 else "",
            }
            msgs.append(entry)
        return msgs

    # ----- NGAP (N2) -----------------------------------------------------

    def analyze_ngap(self):
        out, _ = _run([
            "-Y", "ngap",
            "-T", "fields", "-E", "separator=|",
            "-e", "frame.number",
            "-e", "frame.time",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "ngap.NAS_PDU",
            "-e", "_ws.col.Info",
        ], self.filepath)

        msgs = []
        for line in out.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split("|")
            msgs.append({
                "index": int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0,
                "time": parts[1] if len(parts) > 1 else "",
                "src": parts[2] if len(parts) > 2 else "",
                "dst": parts[3] if len(parts) > 3 else "",
                "nas_pdu": parts[4] if len(parts) > 4 and parts[4] else "",
                "info": parts[5] if len(parts) > 5 else "",
            })
        return msgs

    # ----- HTTP ----------------------------------------------------------

    def analyze_http(self):
        out, _ = _run([
            "-Y", "http",
            "-T", "fields", "-E", "separator=|",
            "-e", "frame.number",
            "-e", "frame.time",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "tcp.srcport",
            "-e", "tcp.dstport",
            "-e", "http.request.method",
            "-e", "http.request.uri",
            "-e", "http.response.code",
            "-e", "http.host",
            "-e", "http.content_type",
            "-e", "_ws.col.Info",
        ], self.filepath)

        msgs = []
        for line in out.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split("|")
            msgs.append({
                "index": int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0,
                "time": parts[1] if len(parts) > 1 else "",
                "src": parts[2] if len(parts) > 2 else "",
                "dst": parts[3] if len(parts) > 3 else "",
                "src_port": parts[4] if len(parts) > 4 else "",
                "dst_port": parts[5] if len(parts) > 5 else "",
                "method": parts[6] if len(parts) > 6 else "",
                "uri": parts[7] if len(parts) > 7 else "",
                "status": parts[8] if len(parts) > 8 else "",
                "host": parts[9] if len(parts) > 9 else "",
                "content_type": parts[10] if len(parts) > 10 else "",
                "info": parts[11] if len(parts) > 11 else "",
            })
        return msgs

    # ----- DNS -----------------------------------------------------------

    def analyze_dns(self):
        out, _ = _run([
            "-Y", "dns",
            "-T", "fields", "-E", "separator=|",
            "-e", "frame.number",
            "-e", "frame.time",
            "-e", "ip.src",
            "-e", "ip.dst",
            "-e", "dns.id",
            "-e", "dns.flags.response",
            "-e", "dns.qry.name",
            "-e", "dns.resp.name",
            "-e", "_ws.col.Info",
        ], self.filepath)

        msgs = []
        for line in out.strip().split("\n"):
            if not line.strip():
                continue
            parts = line.split("|")
            entry = {
                "index": int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0,
                "time": parts[1] if len(parts) > 1 else "",
                "src": parts[2] if len(parts) > 2 else "",
                "dst": parts[3] if len(parts) > 3 else "",
                "dns_id": parts[4] if len(parts) > 4 else "",
                "is_response": parts[5] if len(parts) > 5 else "",
                "query": parts[6] if len(parts) > 6 else "",
                "response": parts[7] if len(parts) > 7 else "",
                "info": parts[8] if len(parts) > 8 else "",
            }
            entry["type"] = "Response" if entry["is_response"] == "1" else "Query"
            msgs.append(entry)
        return msgs

    # ----- NAS templates -------------------------------------------------

    def run_templates(self, names):
        if "all" in names:
            names = list(NAS_TEMPLATES.keys())
        results = {}
        for name in names:
            tpl = NAS_TEMPLATES.get(name)
            if not tpl:
                print(f"[!] 未知模板 '{name}'，可用: {list(NAS_TEMPLATES.keys())}")
                continue
            print(f"[*] 模板: {tpl['name']}")
            matches = self.search_keywords(tpl["keywords"], case_sensitive=False, proto="nas")
            results[name] = {
                "template_name": tpl["name"],
                "matches": matches,
                "count": len(matches),
            }
        return results

    # ----- Export --------------------------------------------------------

    def export_text(self, data, path, title="Analysis Results"):
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"{'='*60}\n")
            f.write(f"  {title}\n")
            f.write(f"  文件: {self.filepath}\n")
            f.write(f"  时间: {datetime.now():%Y-%m-%d %H:%M:%S}\n")
            f.write(f"{'='*60}\n\n")
            self._write_data(f, data, 0)
        print(f"[*] 文本报告: {path}")

    def _write_data(self, f, data, depth):
        indent = "  " * depth
        if isinstance(data, list):
            f.write(f"{indent}共 {len(data)} 条\n\n")
            for i, item in enumerate(data[:200], 1):
                f.write(f"{indent}--- #{i} ---\n")
                if isinstance(item, dict):
                    for k, v in item.items():
                        vs = str(v)
                        if len(vs) > 200:
                            vs = vs[:200] + "…"
                        f.write(f"{indent}  {k}: {vs}\n")
                else:
                    f.write(f"{indent}  {item}\n")
                f.write("\n")
        elif isinstance(data, dict):
            for k, v in data.items():
                if isinstance(v, (dict, list)):
                    f.write(f"\n{indent}[{k}]\n")
                    self._write_data(f, v, depth + 1)
                else:
                    vs = str(v)
                    if len(vs) > 200:
                        vs = vs[:200] + "…"
                    f.write(f"{indent}{k}: {vs}\n")

    def export_json(self, data, path):
        with open(path, "w", encoding="utf-8") as f:
            json.dump(_serialize(data), f, indent=2, ensure_ascii=False)
        print(f"[*] JSON: {path}")

    def export_csv(self, data, path):
        if isinstance(data, dict):
            rows = []
            for section, val in data.items():
                if isinstance(val, dict) and "matches" in val:
                    for m in val.get("matches", []):
                        m["_section"] = section
                        rows.append(m)
            data = rows
        if not data:
            print("[!] 无数据，跳过 CSV")
            return
        fieldnames = list(dict.fromkeys(k for row in data for k in row))
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=fieldnames)
            w.writeheader()
            for row in data:
                w.writerow({k: _csv_safe(v) for k, v in row.items()})
        print(f"[*] CSV: {path}")


# ============================================================
# CLI
# ============================================================

def build_parser():
    p = argparse.ArgumentParser(
        prog="pcap_analyzer.py",
        description="Wireshark 抓包分析工具 — 关键字搜索 / 5G NAS / NGAP / HTTP / DNS",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=f"""\
使用示例:
  # 关键字搜索（在协议解码树中查找）
  %(prog)s -f capture.pcapng -k "Registration Request" "PDU Session"

  # 正则搜索
  %(prog)s -f capture.pcapng -k "Registration|Authentication" --regex

  # 5G NAS 模板（内置关键字）
  %(prog)s -f capture.pcapng --template all
  %(prog)s -f capture.pcapng --template registration authentication

  # 协议级分析
  %(prog)s -f capture.pcapng --nas           # 5G NAS 信令 (N1)
  %(prog)s -f capture.pcapng --ngap          # NGAP 过程 (N2)
  %(prog)s -f capture.pcapng --http          # HTTP 流量
  %(prog)s -f capture.pcapng --dns           # DNS 查询

  # 导出报告
  %(prog)s -f capture.pcapng --nas -o report.json --format json
  %(prog)s -f capture.pcapng -k error -o result.csv --format csv

  # 仅摘要
  %(prog)s -f capture.pcapng --summary

内置模板: {', '.join(NAS_TEMPLATES)}
""",
    )
    p.add_argument("-f", "--file", required=True, help="pcap/pcapng 文件路径")
    p.add_argument("-k", "--keyword", nargs="+", help="搜索关键字（在协议解码树中查找）")
    p.add_argument("--proto", default=None,
                   choices=["tcp", "udp", "http", "dns", "nas", "all"],
                   help="协议预过滤 (仅对 -k 有效)")
    p.add_argument("-c", "--case", action="store_true", help="区分大小写")
    p.add_argument("--regex", action="store_true", help="关键字作为正则表达式")

    p.add_argument("--nas", action="store_true", help="5G NAS (N1) 信令分析")
    p.add_argument("--ngap", action="store_true", help="NGAP (N2) 过程分析")
    p.add_argument("--http", action="store_true", help="HTTP 流量分析")
    p.add_argument("--dns", action="store_true", help="DNS 分析")
    p.add_argument("--template", nargs="+", help="内置 NAS 关键字模板 (all=全部)")

    p.add_argument("-o", "--output", help="输出文件路径")
    p.add_argument("--format", choices=["text", "json", "csv"], default="text",
                   help="输出格式 (默认 text)")
    p.add_argument("--summary", action="store_true", help="仅显示摘要统计")
    return p


def main():
    parser = build_parser()
    args = parser.parse_args()

    if not any([args.keyword, args.nas, args.ngap, args.http, args.dns,
                args.template, args.summary]):
        parser.error("至少指定一个分析模式: -k / --nas / --ngap / --http / --dns / --template / --summary")

    # Check tshark
    ver = tshark_version()
    if ver is None:
        print(f"[!] tshark 不可用: {TSHARK_PATH}", file=sys.stderr)
        sys.exit(1)
    print(f"[*] tshark {ver[0]}.{ver[1]} 已就绪")

    try:
        ana = PcapAnalyzer(args.file)
    except FileNotFoundError as e:
        print(f"[!] {e}", file=sys.stderr)
        sys.exit(1)

    total = ana._count()
    print(f"[*] 加载: {args.file}  ({total} 个包)")

    if args.summary:
        print(f"\n  文件: {ana.filepath}")
        print(f"  总包数: {total}")
        print(f"\n  协议分布:")
        for proto, cnt in ana.proto_distribution().most_common(20):
            pct = cnt / total * 100 if total else 0
            print(f"    {proto}: {cnt} ({pct:.1f}%)")
        return

    all_results = {}

    # 1. Keyword search
    if args.keyword:
        print(f"\n[*] 关键字搜索: {args.keyword}")
        kw = ana.search_keywords(args.keyword, args.case, args.proto, args.regex)
        all_results["keyword_search"] = {"keywords": args.keyword, "matches": kw, "count": len(kw)}
        print(f"    -> {len(kw)} 条匹配")
        if kw:
            # Show sample matches
            for m in kw[:5]:
                print(f"    Packet #{m['index']}: {m.get('protocols','')} -> [{m['keyword']}]")

    # 2. 5G NAS
    if args.nas:
        print(f"\n[*] 5G NAS 分析…")
        nas = ana.analyze_5g_nas()
        all_results["5g_nas"] = {"matches": nas, "count": len(nas)}
        print(f"    -> {len(nas)} 条 NAS 消息")
        if nas:
            by_type = Counter(m.get("msg_name", "") for m in nas)
            for msg, cnt in by_type.most_common():
                print(f"       {msg if msg else '(unknown)'}: {cnt}")

    # 3. NGAP
    if args.ngap:
        print(f"\n[*] NGAP 分析…")
        ngap = ana.analyze_ngap()
        all_results["ngap"] = {"matches": ngap, "count": len(ngap)}
        print(f"    -> {len(ngap)} 条 NGAP 消息")
        with_nas = sum(1 for m in ngap if m.get("nas_pdu"))
        print(f"       其中含 NAS-PDU: {with_nas}")

    # 4. HTTP
    if args.http:
        print(f"\n[*] HTTP 分析…")
        http = ana.analyze_http()
        all_results["http"] = {"matches": http, "count": len(http)}
        print(f"    -> {len(http)} 条 HTTP 消息")
        if http:
            methods = Counter(m.get("method", "?") for m in http if m.get("method"))
            if methods:
                print(f"       方法: {dict(methods.most_common())}")
            st = Counter(m.get("status", "?") for m in http if m.get("status"))
            if st:
                print(f"       状态码: {dict(st.most_common())}")

    # 5. DNS
    if args.dns:
        print(f"\n[*] DNS 分析…")
        dns = ana.analyze_dns()
        all_results["dns"] = {"matches": dns, "count": len(dns)}
        print(f"    -> {len(dns)} 条 DNS 消息")

    # 6. Templates
    if args.template:
        tpl = ana.run_templates(args.template)
        all_results["templates"] = tpl

    # ----- summary line -----
    print(f"\n{'='*50}")
    print(f"  分析摘要")
    print(f"{'='*50}")
    print(f"  文件: {ana.filepath}")
    print(f"  总包数: {total}")
    for section, val in all_results.items():
        if isinstance(val, dict):
            if section == "templates":
                cnt = sum(sub.get("count", 0) for sub in val.values() if isinstance(sub, dict))
            else:
                cnt = val.get("count", len(val.get("matches", [])))
            print(f"  {section}: {cnt} 条匹配")
    print(f"{'='*50}\n")

    # ----- export -----
    if args.output:
        fmt = args.format
        if fmt == "text":
            ana.export_text(all_results, args.output)
        elif fmt == "json":
            ana.export_json(all_results, args.output)
        elif fmt == "csv":
            ana.export_csv(all_results, args.output)


if __name__ == "__main__":
    main()
