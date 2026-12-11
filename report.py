"""Offline HTML report for ai-intrusion-hunt results (one host or a fleet).

One self-contained file: inline CSS, no JavaScript, no external requests. Every value taken from the
results is HTML-escaped, because file names, process command lines and log fields can be chosen by an
attacker. Secrets never reach this module: findings carry only fingerprints.
"""
import html
import json
from collections import Counter, defaultdict

import ihlib

SEV_RANK = {"high": 0, "medium": 1, "low": 2, "info": 3}

T = {
    "en": {
        "title": "AI intrusion hunt report",
        "generated": "Generated", "hosts": "Hosts", "tz": "host time zones", "times": "All times are UTC.",
        "v_high": "Action needed: intrusion traces or high-risk settings found",
        "v_medium": "Review recommended: medium-risk findings",
        "v_ok": "No high or medium findings",
        "v_ok_note": "No evidence found is not proof of safety. Check the skipped items and run regularly.",
        "first": "Check these first", "fleet": "Across hosts", "all": "All findings", "skipped": "Skipped checks",
        "timeline": "Timeline (UTC)", "fix": "What to do", "detail": "Details", "none": "None",
        "sev": {"high": "High", "medium": "Medium", "low": "Low", "info": "Info"},
        "count_line": "{h} high · {m} medium · {l} low",
        "readonly": "Produced by ai-intrusion-hunt {v}: read-only, no network traffic, secrets shown only as fingerprints.",
        "more": "{n} more in the timeline", "root_no": "not root: coverage is partial",
        "when": "When", "host": "Host", "check": "Check", "what": "Finding",
    },
    "ko": {
        "title": "AI 침투 흔적 점검 보고서",
        "generated": "생성 시각", "hosts": "점검 서버", "tz": "서버 시간대", "times": "모든 시각은 UTC 기준.",
        "v_high": "조치 필요: 침투 흔적 또는 고위험 설정 발견",
        "v_medium": "점검 권장: 중간 위험 항목 발견",
        "v_ok": "높음·중간 위험 항목 없음",
        "v_ok_note": "발견 항목 없음이 안전 보장은 아님. 건너뛴 점검 항목 확인 및 정기 실행 권장.",
        "first": "먼저 확인할 항목", "fleet": "서버 간 연관 분석", "all": "전체 결과", "skipped": "건너뛴 점검",
        "timeline": "시간순 기록 (UTC)", "fix": "조치 방법", "detail": "세부 정보", "none": "없음",
        "sev": {"high": "높음", "medium": "중간", "low": "낮음", "info": "정보"},
        "count_line": "높음 {h} · 중간 {m} · 낮음 {l}",
        "readonly": "ai-intrusion-hunt {v} 생성: 읽기 전용, 외부 통신 없음, 비밀값은 지문으로만 표시.",
        "more": "나머지 {n}건은 시간순 기록 참조", "root_no": "root 아님: 일부 점검 제한",
        "when": "시각", "host": "서버", "check": "점검", "what": "내용",
    },
}

# (check prefix, english, korean). The first matching prefix wins, so specific ids come first.
FIX = [
    ("baseline-tampered", "Treat the host as compromised: the saved baseline was edited. Isolate it and start incident response.",
     "서버 침해 간주: 저장된 기준 상태 파일 변조. 서버 격리 후 침해 대응 착수."),
    ("login-brute-force", "Allow SSH only from the VPN or a jump host, and block repeated failures (for example fail2ban).",
     "SSH 접속을 VPN·점프 서버로 제한, 반복 실패 차단(fail2ban 등) 적용."),
    ("login-", "Confirm the login with the account owner. If nobody recognises it, lock the account, rotate its password and keys, and review what it ran (sudo log, shell history).",
     "계정 소유자에게 접속 여부 확인. 확인되지 않으면 계정 잠금, 비밀번호·키 교체, 실행 내역(sudo 로그, 셸 기록) 검토."),
    ("account-many-sources", "One account is used from many places. Give each person their own account, require MFA or VPN-only SSH, and rotate the shared credentials.",
     "한 계정이 여러 곳에서 사용됨. 개인별 계정 분리, MFA 또는 VPN 전용 SSH 적용, 공유 자격증명 교체."),
    ("account-", "Remove extra UID 0 accounts and lock accounts with an empty password (passwd -l).",
     "추가 UID 0 계정 삭제, 빈 비밀번호 계정 잠금(passwd -l)."),
    ("proc-security-tool", "A known security scanner is running. Confirm it is your team's run.",
     "알려진 보안 점검 도구 실행 중. 자체 점검 여부 확인."),
    ("proc-remote-agent", "A remote-access agent is running. Confirm it is approved; remove it if not.",
     "원격 접속 에이전트 실행 중. 승인 여부 확인, 미승인 시 제거."),
    ("proc-not-hidden", "Every user can see all processes and their command lines. Mount /proc with hidepid=2 (or hidepid=invisible) so users see only their own.",
     "모든 사용자가 전체 프로세스와 명령줄 열람 가능. /proc를 hidepid=2(또는 invisible)로 마운트해 본인 프로세스만 표시."),
    ("proc-ssh-tunnel", "Find who opened the tunnel. If it is not approved, stop it and set AllowTcpForwarding no in sshd_config.",
     "터널 생성자 확인. 미승인 시 종료 후 sshd_config에 AllowTcpForwarding no 설정."),
    ("net-sshd-forward", "An SSH session is forwarding ports. Identify the session owner; set AllowTcpForwarding no if forwarding is not needed.",
     "SSH 세션이 포트 전달 중. 세션 소유자 확인, 불필요 시 AllowTcpForwarding no 설정."),
    ("proc-fileless", "Do not kill it yet. Ask your incident response team to copy the process image and memory first, then isolate the host.",
     "즉시 종료 금지. 침해 대응 담당이 프로세스 이미지·메모리 확보 후 서버 격리."),
    ("proc-memfd", "Do not kill it yet. Ask your incident response team to copy the process image and memory first, then isolate the host.",
     "즉시 종료 금지. 침해 대응 담당이 프로세스 이미지·메모리 확보 후 서버 격리."),
    ("proc-deleted-exe", "The program file was deleted while running. Preserve /proc/<pid>/exe and memory before stopping it, then investigate.",
     "실행 중 프로그램 파일 삭제됨. 종료 전 /proc/<pid>/exe 및 메모리 확보 후 조사."),
    ("proc-tmp-exec", "Programs should not run from /tmp or /dev/shm. Preserve the file, then isolate the host and investigate.",
     "/tmp·/dev/shm 실행 프로그램. 파일 확보 후 서버 격리 및 조사."),
    ("proc-traced", "Another process is attached to this one (possible injection or credential theft). Identify the tracer and investigate.",
     "다른 프로세스가 연결됨(주입·자격증명 탈취 가능성). 연결 프로세스 확인 및 조사."),
    ("proc-ld-preload", "A library is injected into the process. Check the library path; treat unknown libraries as a rootkit sign.",
     "프로세스에 라이브러리 주입. 경로 확인, 미확인 라이브러리는 루트킷 징후로 간주."),
    ("persist-ld-preload", "/etc/ld.so.preload loads a library into every program. Treat as a rootkit sign unless you installed it.",
     "/etc/ld.so.preload가 모든 프로그램에 라이브러리 주입. 직접 설치한 경우 외 루트킷 징후로 간주."),
    ("proc-env-secret", "Move the secret out of the environment into a secret manager or a 600-mode file, then rotate it.",
     "환경변수의 비밀값을 비밀 관리 도구 또는 권한 600 파일로 이동 후 교체."),
    ("proc-cmdline-secret", "Passwords on the command line are visible to every user via ps. Pass them by file or stdin, then rotate.",
     "명령줄 비밀번호는 ps로 모든 사용자에게 노출. 파일·표준입력 전달로 변경 후 교체."),
    ("proc-", "Isolate the host from the network, preserve memory and disk, then stop the process and investigate.",
     "서버 네트워크 격리, 메모리·디스크 확보 후 프로세스 종료 및 조사."),
    ("net-", "Identify the process behind the connection. Add it to the allowlist if it is expected; otherwise block it and investigate.",
     "연결 프로세스 확인. 정상이면 허용 목록에 추가, 아니면 차단 후 조사."),
    ("sudo-nopasswd", "Remove NOPASSWD, or limit it to specific commands. Password-free sudo turns any stolen login into root.",
     "NOPASSWD 제거 또는 특정 명령으로 제한. 비밀번호 없는 sudo는 탈취 계정을 즉시 root로 만듦."),
    ("sshd-root-password", "Set PermitRootLogin no (or prohibit-password) in sshd_config.",
     "sshd_config에 PermitRootLogin no(또는 prohibit-password) 설정."),
    ("sshd-password-auth", "Set PasswordAuthentication no and use keys or certificates.",
     "PasswordAuthentication no 설정, 키 또는 인증서 사용."),
    ("sshd-", "Review the sshd setting and restore the default unless it is needed.",
     "sshd 설정 검토, 필요한 경우 외 기본값 복원."),
    ("key-file-recent", "An authorized_keys file changed recently. Confirm every key with its owner and remove unknown keys.",
     "authorized_keys 최근 변경. 키별 소유자 확인, 미확인 키 삭제."),
    ("baseline-new-authorized_keys", "A new SSH key was added since the baseline. Confirm the owner; remove it if unknown.",
     "기준 상태 이후 SSH 키 추가. 소유자 확인, 미확인 시 삭제."),
    ("baseline-new-accounts", "A new account appeared since the baseline. Confirm who created it.",
     "기준 상태 이후 계정 추가. 생성자 확인."),
    ("baseline-new-sudoers", "A sudoers rule was added since the baseline. Confirm it was approved.",
     "기준 상태 이후 sudoers 규칙 추가. 승인 여부 확인."),
    ("baseline-", "Something changed since the baseline. Confirm it was approved, then run baseline update.",
     "기준 상태 이후 변경 발생. 승인 여부 확인 후 baseline update 실행."),
    ("persist-", "A startup or scheduled file changed. Compare it with the package version (dpkg -V or rpm -V) and remove unknown entries.",
     "시작·예약 실행 파일 변경. 패키지 원본과 비교(dpkg -V, rpm -V), 미확인 항목 제거."),
    ("suid-unusual", "A SUID file sits in a user-writable place. Remove the SUID bit (chmod u-s) unless it is required.",
     "사용자 쓰기 가능 위치의 SUID 파일. 필요한 경우 외 SUID 제거(chmod u-s)."),
    ("history-secret-in-history", "A secret was typed on the command line. Rotate it and clear that history line.",
     "명령줄에 비밀값 입력 흔적. 비밀값 교체 후 해당 기록 삭제."),
    ("history-", "Review the session that ran these commands. Rotate any keys or tokens that were searched for or read.",
     "해당 명령 실행 세션 검토. 탐색·열람 대상 키·토큰 교체."),
    ("ai-memory-secret", "Remove the secret from the AI memory or transcript file and rotate it. Assume anything in agent memory can leak.",
     "AI 메모리·대화 기록에서 비밀값 삭제 후 교체. 에이전트 메모리 내용은 유출 가능 전제."),
    ("ai-memory-injection", "Remove the planted instruction, then review what the agent did since it appeared (commands, files, outbound requests).",
     "삽입된 지시문 삭제 후 이후 에이전트 실행 내역(명령, 파일, 외부 요청) 검토."),
    ("ai-memory-hidden-text", "Remove the invisible characters; they are used to hide instructions from people.",
     "보이지 않는 문자 삭제. 사람이 볼 수 없게 지시문을 숨기는 수법."),
    ("ai-memory-world-", "Restrict the file to its owner (chmod 600, folders 700).",
     "소유자 전용 권한으로 변경(파일 600, 폴더 700)."),
    ("ai-store-exposed", "Bind the vector database or model server to localhost, or put authentication in front of it.",
     "벡터 DB·모델 서버를 localhost로 제한하거나 인증 적용."),
    ("ai-vector-store", "Check who can read this vector store and whether it holds sensitive documents.",
     "벡터 저장소 열람 권한 및 민감 문서 포함 여부 확인."),
    ("dump-file", "Memory dumps contain decrypted secrets. Delete the dump securely and rotate secrets the process held.",
     "메모리 덤프에 복호화된 비밀값 포함. 덤프 안전 삭제 후 해당 프로세스 비밀값 교체."),
    ("kernel-", "Harden with sysctl: kernel.yama.ptrace_scope=1 or higher, fs.suid_dumpable=0, kernel.kptr_restrict=1.",
     "sysctl 강화: kernel.yama.ptrace_scope=1 이상, fs.suid_dumpable=0, kernel.kptr_restrict=1."),
    ("jvm-", "Add -XX:+DisableAttachMechanism, and remove HeapDumpOnOutOfMemoryError or point it to a protected folder.",
     "-XX:+DisableAttachMechanism 추가, HeapDumpOnOutOfMemoryError 제거 또는 보호 폴더 지정."),
    ("spread-", "One source or key reached many hosts. Rotate that key on every listed host and confirm each login.",
     "한 출처·키가 여러 서버에 접속. 해당 키 전 서버 교체 및 접속별 확인."),
    ("key-reach", "One key opens many hosts. Use a separate key per host or role, or short-lived SSH certificates.",
     "한 키로 여러 서버 접근 가능. 서버·역할별 키 분리 또는 단기 SSH 인증서 사용."),
    ("secret-reused", "The same secret is stored on several hosts. Rotate it everywhere and give each system its own secret.",
     "동일 비밀값이 여러 서버에 저장. 전체 교체 후 시스템별 개별 비밀값 사용."),
]


def fix_for(check, lang):
    for prefix, en, ko in FIX:
        if check.startswith(prefix):
            return ko if lang == "ko" else en
    return "세부 정보 검토." if lang == "ko" else "Review the details."


def _e(v):
    return html.escape(str(v), quote=True)


def _val(v, limit=300):
    if isinstance(v, (list, tuple)):
        s = ", ".join(json.dumps(x, ensure_ascii=False, sort_keys=True) if isinstance(x, (dict, list)) else str(x) for x in v[:30])
        if len(v) > 30:
            s += " …(+%d)" % (len(v) - 30)
    elif isinstance(v, dict):
        s = json.dumps(v, ensure_ascii=False, sort_keys=True)
    else:
        s = str(v)
    return s if len(s) <= limit else s[:limit] + "…"


def _details(d):
    if not d:
        return ""
    rows = "".join("<tr><th>%s</th><td>%s</td></tr>" % (_e(k), _e(_val(v))) for k, v in sorted(d.items()))
    return "<table class=kv>%s</table>" % rows


def _merge(details):
    """Several findings of one kind: each field with its distinct values."""
    out = {}
    for d in details:
        for k, v in (d or {}).items():
            key = json.dumps(v, ensure_ascii=False, sort_keys=True) if isinstance(v, (dict, list)) else str(v)
            vals = out.setdefault(k, [])
            if key not in vals:
                vals.append(key)
    return {k: (v[0] if len(v) == 1 else v) for k, v in out.items()}


def _groups(rows):
    """Group findings with the same severity, check, title and host, keeping order."""
    g = {}
    for r in rows:
        k = (r.get("severity"), r.get("check") or "", r.get("title") or "", r.get("host"))
        g.setdefault(k, []).append(r)
    return list(g.items())


def _group_card(t, lang, key, rs):
    sev, check, title, host = key
    times = sorted(r.get("ts_utc") or "" for r in rs)
    when = times[0] if len(set(times)) == 1 else "%s … %s" % (times[0], times[-1])
    detail = rs[0].get("detail") if len(rs) == 1 else _merge(r.get("detail") for r in rs)
    return _card(t, lang, sev, check, title, host, when, detail, len(rs))


def _card(t, lang, sev, check, title, host=None, when=None, detail=None, count=1):
    meta = " · ".join(_e(x) for x in (host, check, when) if x)
    if count > 1:
        title = "%s (×%d)" % (title, count)
    return ('<article class="card s-%s"><div class=ch><span class="sev s-%s">%s</span><b>%s</b></div>'
            '<div class=meta>%s</div><div class=fix><span>%s</span> %s</div>'
            '<details><summary>%s</summary>%s</details></article>') % (
        _e(sev), _e(sev), _e(t["sev"].get(sev, sev)), _e(title), meta, _e(t["fix"]), _e(fix_for(check, lang)),
        _e(t["detail"]), _details(detail or {}))


CSS = """
:root{--bg:#f6f8f7;--card:#fff;--ink:#14231f;--muted:#5a6b66;--line:#dce5e2;--hi:#b42318;--hisoft:#fdecea;--md:#8a5a00;--mdsoft:#fff4d6;
--lo:#2f5d8a;--losoft:#e8f0f8;--ok:#0b7a6b;--oksoft:#e3f1ee;color-scheme:light}
@media (prefers-color-scheme:dark){:root{--bg:#0f1513;--card:#161e1b;--ink:#e2ebe7;--muted:#93a39c;--line:#2a3632;--hi:#ff8a80;--hisoft:#3a1d1b;
--md:#f0c060;--mdsoft:#3a2f14;--lo:#8fb8e8;--losoft:#1a2a3a;--ok:#5cc79f;--oksoft:#163029;color-scheme:dark}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.55 system-ui,-apple-system,"Segoe UI","Malgun Gothic",sans-serif;padding:24px 16px}
.wrap{max-width:1040px;margin:0 auto}h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:32px 0 12px}
.sub{color:var(--muted);font-size:13.5px}.verdict{border-radius:14px;padding:18px 20px;margin:18px 0;border:1px solid var(--line)}
.verdict b{font-size:19px;display:block}.v-high{background:var(--hisoft);border-color:var(--hi)}.v-high b{color:var(--hi)}
.v-medium{background:var(--mdsoft);border-color:var(--md)}.v-medium b{color:var(--md)}.v-ok{background:var(--oksoft);border-color:var(--ok)}.v-ok b{color:var(--ok)}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:14px 16px;margin:0 0 10px;min-width:0}
.ch{display:flex;gap:8px;align-items:center;flex-wrap:wrap}.meta{color:var(--muted);font-size:13px;margin:4px 0 8px;overflow-wrap:anywhere}
.fix{font-size:14px}.fix span{font-weight:700;margin-right:4px}.sev{font-size:12px;font-weight:700;border-radius:999px;padding:1px 9px;white-space:nowrap}
.sev.s-high{background:var(--hisoft);color:var(--hi)}.sev.s-medium{background:var(--mdsoft);color:var(--md)}.sev.s-low,.sev.s-info{background:var(--losoft);color:var(--lo)}
details{margin-top:8px}summary{cursor:pointer;color:var(--muted);font-size:13px}
table{border-collapse:collapse;width:100%;font-size:13px}.kv th{text-align:left;color:var(--muted);font-weight:600;padding:3px 10px 3px 0;vertical-align:top;white-space:nowrap}
.kv td{padding:3px 0;overflow-wrap:anywhere;font-family:ui-monospace,Consolas,monospace}
.tl{display:block;overflow-x:auto}.tl th,.tl td{border-bottom:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}
.tl td{overflow-wrap:anywhere}.grp>summary{font-size:15px;font-weight:700;color:var(--ink)}footer{color:var(--muted);font-size:12.5px;margin-top:32px}
"""


def build(recs, hosts_meta, findings, fleet, lang="en"):
    t = T.get(lang, T["en"])
    counts = Counter(r.get("severity") for r in findings)
    for f in fleet:
        counts[f[0]] += 1
    verdict = "high" if counts["high"] else "medium" if counts["medium"] else "ok"
    gen = ihlib.iso(ihlib.utc_now())
    hosts = sorted(h for h in hosts_meta if h)
    tzs = ", ".join("%s=%s" % (h, hosts_meta[h].get("host_tz")) for h in hosts)
    nonroot = sorted({h for h in hosts if hosts_meta[h].get("euid") not in (0, None)})

    out = ['<!doctype html><html lang="%s"><head><meta charset="utf-8">' % _e(lang),
           '<meta name="viewport" content="width=device-width,initial-scale=1">',
           '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
           "<title>%s</title><style>%s</style></head><body><div class=wrap>" % (_e(t["title"]), CSS),
           "<h1>%s</h1>" % _e(t["title"]),
           '<div class=sub>%s %s · %s: %s (%s: %s) · %s</div>' % (
               _e(t["generated"]), _e(gen), _e(t["hosts"]), _e(", ".join(hosts) or "-"), _e(t["tz"]), _e(tzs or "-"), _e(t["times"]))]
    if nonroot:
        out.append('<div class=sub>%s: %s</div>' % (_e(t["root_no"]), _e(", ".join(nonroot))))
    vt = {"high": t["v_high"], "medium": t["v_medium"], "ok": t["v_ok"]}[verdict]
    out.append('<section class="verdict v-%s"><b>%s</b>%s<div class=sub>%s</div></section>' % (
        verdict, _e(vt), "<div>%s</div>" % _e(t["v_ok_note"]) if verdict == "ok" else "",
        _e(t["count_line"].format(h=counts["high"], m=counts["medium"], l=counts["low"]))))

    ordered = sorted(findings, key=lambda r: (SEV_RANK.get(r.get("severity"), 9), r.get("host") or "", r.get("check") or "", r.get("ts_utc") or ""))
    top = [g for g in _groups(ordered) if g[0][0] in ("high", "medium")][:10]
    if fleet:
        out.append("<h2>%s</h2>" % _e(t["fleet"]))
        for sev, check, title, d in sorted(fleet, key=lambda x: SEV_RANK.get(x[0], 9)):
            out.append(_card(t, lang, sev, check, title, detail=d))
    out.append("<h2>%s</h2>" % _e(t["first"]))
    if not top:
        out.append('<p class=sub>%s</p>' % _e(t["none"]))
    for key, rs in top:
        out.append(_group_card(t, lang, key, rs))

    out.append("<h2>%s</h2>" % _e(t["all"]))
    by_sev = defaultdict(list)
    for r in ordered:
        by_sev[r.get("severity")].append(r)
    for sev in ("high", "medium", "low", "info"):
        rs = by_sev.get(sev)
        if not rs:
            continue
        out.append('<details class=grp><summary>%s (%d)</summary>' % (_e(t["sev"][sev]), len(rs)))
        gs = _groups(rs)
        for key, grs in gs[:300]:
            out.append(_group_card(t, lang, key, grs))
        if len(gs) > 300:
            out.append('<p class=sub>%s</p>' % _e(t["more"].format(n=sum(len(x[1]) for x in gs[300:]))))
        out.append("</details>")
    if not ordered:
        out.append('<p class=sub>%s</p>' % _e(t["none"]))

    skipped = defaultdict(set)
    for r in recs:
        if r.get("title") == "check skipped":
            skipped[r.get("host")].add("%s: %s" % (r.get("check"), (r.get("detail") or {}).get("reason", "")))
    out.append("<h2>%s</h2>" % _e(t["skipped"]))
    if skipped:
        out.append("<ul>%s</ul>" % "".join("<li><b>%s</b>: %s</li>" % (_e(h), _e("; ".join(sorted(cs)))) for h, cs in sorted(skipped.items(), key=lambda x: str(x[0]))))
    else:
        out.append('<p class=sub>%s</p>' % _e(t["none"]))

    events = sorted((r for r in recs if r.get("kind") in ("finding", "event")), key=lambda r: r.get("ts_utc") or "")
    out.append("<h2>%s</h2>" % _e(t["timeline"]))
    out.append('<table class=tl><thead><tr><th>%s</th><th>%s</th><th>%s</th><th>%s</th></tr></thead><tbody>' % (
        _e(t["when"]), _e(t["host"]), _e(t["check"]), _e(t["what"])))
    for r in events[-1000:]:
        out.append("<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
            _e(r.get("ts_utc")), _e(r.get("host")), _e(r.get("check")), _e(r.get("title"))))
    out.append("</tbody></table>")
    out.append("<footer>%s</footer></div></body></html>" % _e(t["readonly"].format(v=ihlib.VERSION)))
    return "\n".join(out), verdict


# ---- terminal output -------------------------------------------------------------------------

_BIDI = {0x200E, 0x200F, 0x061C} | set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A))


def _t(v, limit=None):
    """Make a value safe to print: control characters (ESC, CR, C1 such as CSI) and bidi overrides
    become visible \\xNN or \\uNNNN, so log fields chosen by an attacker cannot drive the terminal."""
    s = str(v)
    out = []
    for ch in s:
        o = ord(ch)
        if o < 0x20 or 0x7F <= o <= 0x9F:
            out.append("\\x%02x" % o)
        elif o in _BIDI:
            out.append("\\u%04x" % o)
        else:
            out.append(ch)
    s = "".join(out)
    return s if limit is None or len(s) <= limit else s[:limit] + "…"


_ANSI = {"high": "1;31", "medium": "1;33", "low": "36", "info": "2", "ok": "1;32", "dim": "2", "bold": "1"}


def text(recs, hosts_meta, findings, fleet, lang="en", color=False, all_details=False):
    """Plain-text report for the terminal: verdict, findings grouped as in the HTML report, what to do,
    and skipped checks. Low findings are one line each unless all_details; info is left to the HTML."""
    t = T.get(lang, T["en"])

    def c(kind, s):
        return "\033[%sm%s\033[0m" % (_ANSI[kind], s) if color else s

    counts = Counter(r.get("severity") for r in findings)
    for f in fleet:
        counts[f[0]] += 1
    verdict = "high" if counts["high"] else "medium" if counts["medium"] else "ok"
    hosts = sorted(h for h in hosts_meta if h)
    nonroot = sorted({h for h in hosts if hosts_meta[h].get("euid") not in (0, None)})
    out = [c("bold", t["title"]),
           c("dim", "%s: %s · %s" % (t["hosts"], _t(", ".join(hosts) or "-"), t["times"]))]
    if nonroot:
        out.append(c("medium", "%s: %s" % (t["root_no"], _t(", ".join(nonroot)))))
    vt = {"high": t["v_high"], "medium": t["v_medium"], "ok": t["v_ok"]}[verdict]
    out += ["", c(verdict, vt), t["count_line"].format(h=counts["high"], m=counts["medium"], l=counts["low"])]
    if verdict == "ok":
        out.append(c("dim", t["v_ok_note"]))

    def block(sev, check, title, host=None, when=None, detail=None, count=1, full=True):
        tag = c(sev, "[%s]" % t["sev"].get(sev, sev).upper())
        head = "%s %s%s" % (tag, _t(title, 200), " (×%d)" % count if count > 1 else "")
        meta = " · ".join(_t(x, 120) for x in (host, check, when) if x)
        lines = [head, "    " + c("dim", meta)] if meta else [head]
        if full:
            lines.append("    %s: %s" % (c("bold", t["fix"]), fix_for(check or "", lang)))
            for k, v in sorted((detail or {}).items()):
                lines.append("    %s %s" % (c("dim", _t(k, 40) + ":"), _t(_val(v, 400), 400)))
        return lines

    if fleet:
        out += ["", c("bold", "== %s ==" % t["fleet"])]
        for sev, check, title, d in sorted(fleet, key=lambda x: SEV_RANK.get(x[0], 9)):
            out += block(sev, check, title, detail=d)

    ordered = sorted(findings, key=lambda r: (SEV_RANK.get(r.get("severity"), 9), r.get("host") or "", r.get("check") or "", r.get("ts_utc") or ""))
    shown = [g for g in _groups(ordered) if g[0][0] in ("high", "medium", "low")]
    out += ["", c("bold", "== %s ==" % t["all"])]
    if not shown:
        out.append(t["none"])
    for (sev, check, title, host), rs in shown[:300]:
        times = sorted(r.get("ts_utc") or "" for r in rs)
        when = times[0] if len(set(times)) == 1 else "%s … %s" % (times[0], times[-1])
        detail = rs[0].get("detail") if len(rs) == 1 else _merge(r.get("detail") for r in rs)
        out += block(sev, check, title, host, when, detail, len(rs), full=all_details or sev != "low")
    if len(shown) > 300:
        out.append(c("dim", t["more"].format(n=sum(len(x[1]) for x in shown[300:]))))

    skipped = defaultdict(set)
    for r in recs:
        if r.get("title") == "check skipped":
            skipped[r.get("host")].add("%s: %s" % (r.get("check"), (r.get("detail") or {}).get("reason", "")))
    out += ["", c("bold", "== %s ==" % t["skipped"])]
    if skipped:
        for h, cs in sorted(skipped.items(), key=lambda x: str(x[0])):
            out.append("  %s: %s" % (_t(h), _t("; ".join(sorted(cs)), 600)))
    else:
        out.append(t["none"])
    out += ["", c("dim", t["readonly"].format(v=ihlib.VERSION))]
    return "\n".join(out), verdict
