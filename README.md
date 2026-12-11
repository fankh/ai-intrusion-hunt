# ai-intrusion-hunt

Read-only scripts that look for intrusion activity on Linux servers that nobody has noticed yet, including the traces left by AI-assisted attacks. They also inspect AI memory (agent memory files, transcripts, vector/RAG stores) and process memory.

The checks follow common post-compromise techniques in [MITRE ATT&CK](https://attack.mitre.org/techniques/enterprise/): unsecured credentials (T1552), lateral movement over SSH (T1021.004), protocol tunneling (T1572) and file deletion (T1070.004), among others. AI tools can chain these steps quickly, so the traces are easy to miss. Each check here looks for one of them.

## Quick start

Download one file from the [latest release](https://github.com/fankh/ai-intrusion-hunt/releases/latest), check it, and run it:

```bash
curl -LO https://github.com/fankh/ai-intrusion-hunt/releases/latest/download/ai-intrusion-hunt.pyz
curl -LO https://github.com/fankh/ai-intrusion-hunt/releases/latest/download/ai-intrusion-hunt.pyz.sha256
sha256sum -c ai-intrusion-hunt.pyz.sha256
sudo python3 ai-intrusion-hunt.pyz scan            # add --lang ko for a Korean report
sudo python3 ai-intrusion-hunt.pyz scan --cli      # also print the findings in the terminal; the HTML report is still written
```

The scan writes `aih-results/<host>-<UTC time>.html` (open it in any browser, works offline) and `.jsonl` (raw results), and prints one verdict line.

| Command | What it does |
|---|---|
| `scan` | Checks this host (logins, processes, network, accounts, keys, persistence, history, AI memory, process memory) and writes the HTML report and JSON lines. Options: `--allowlist`, `--days`, `--lang en\|ko`, `--format html,json`, `--cli` (findings, what to do and skipped checks printed in the terminal, HTML still written; `--details`, `--color auto\|always\|never`), `--quiet`, `--no-memory`, `--baseline-sha256` |
| `baseline init` / `baseline update` | Saves the current state as normal (only on a host you checked by hand) or accepts approved changes; prints the SHA-256 to keep off the host |
| `report FILE...` | Builds the HTML report from result files; `--cli` also prints it in the terminal |
| `fleet DIR_OR_FILES...` | Report across many hosts, with cross-host analysis (one key or source reaching many hosts), plus Markdown and a CSV timeline |
| `version` | Prints the version |

**Exit codes** (`scan`, `report`, `fleet`): `2` high findings, `1` medium findings, `0` neither. Use them from cron or Ansible:

```bash
sudo python3 ai-intrusion-hunt.pyz scan --quiet --out-dir /var/log/aih || echo "review /var/log/aih" | mail -s "aih $(hostname)" secops@example.com
```

Results and reports are written with owner-only permissions (folder 700, files 600): they list users, paths and IP addresses.

## Details

- **Requirements:** Python 3 standard library only (no pip). Run as root for full coverage. Tested on Python 3.12 (Ubuntu 24.04); the code uses only Python 3.6 syntax, but 3.6–3.11 have not been run.
- **Read-only:** nothing on the host changes except the optional baseline (`/var/lib/ai-intrusion-hunt/baseline.json`, mode 600).
- **No network traffic** from the scripts.
- **Secrets are never printed:** findings carry the rule, place, length and a 12-character SHA-256 fingerprint, so the same secret can be matched across hosts without revealing it.
- **All times are UTC,** and each run records the host's time zone, so logs from servers in different time zones line up.
- **Access times are kept:** files are opened with `O_NOATIME` where the kernel allows it, so "when was `id_rsa` last read" evidence is not overwritten.
- **Process memory is never read directly:** no `/proc/<pid>/mem`, no debugger attach, no new heap dumps. That can stall a production JVM, and a fresh dump is exactly what an attacker wants.
- **Not a substitute for incident response:** if a host may hold evidence, image its disk and RAM first. Any login and process run changes the host.

## Files

| File | Purpose |
|---|---|
| `cli.py`, `__main__.py` | The `ai-intrusion-hunt` command (`scan`, `baseline`, `report`, `fleet`, `version`) |
| `report.py` | Offline HTML report (verdict, findings to check first, what to do for each, timeline; inline CSS, no JavaScript, every value escaped) and the `--cli` terminal view (control characters and bidi overrides from results shown as `\xNN`, so log fields cannot drive the terminal) |
| `tools/build.sh` | Builds `dist/ai-intrusion-hunt.pyz` (one executable file) and its SHA-256 |
| `hunt.py` | Per-host hunt: logins, live sessions, tunnels, processes, accounts, sudo, SSH keys, persistence, shell history, baseline diff |
| `meminspect.py` | `ai`: AI memory (agent memory files, transcripts, vector/RAG stores). `proc`: process memory surfaces and dumps |
| `aggregate.py` | Fleet view across hosts: spread by key or source, an account used from many places, the same secret on many hosts; Markdown report and UTC timeline |
| `run_fleet.sh` | `install`: puts the scripts in root-owned `/usr/local/lib/ai-intrusion-hunt` and checks their SHA-256. `run` / `init-baseline`: runs them with sudo (it may ask for your password), collects results, keeps each baseline's SHA-256 on the admin machine, runs `aggregate.py` |
| `allowlist.example.conf` | Login ranges, normal outbound destinations, automation accounts and expected ports |
| `tests/selftest.sh` | Plants fake attack traces on a throwaway Linux box (a VM or WSL), checks every one is found and that no fake secret value is printed |
| `tests/default_run.sh` | Times a full default run and prints only finding counts |
| `tests/cli_test.sh` | Builds the single file and tests the command: exit codes, report content and escaping, permissions, fleet, baseline |

## What `hunt.py` checks

| Check | Finds | Typical attacker behaviour |
|---|---|---|
| `login-unknown-source` | Successful SSH login from outside the allowlist, with the number of failures before it (0 = the password was already known) | Logging in with stolen credentials from rotating proxies |
| `login-many-sources` | One account logging in from more than N sources | Same |
| `proc-ssh-tunnel`, `net-sshd-forward` | `ssh -R/-D` clients, and sshd sessions listening on extra ports | Reverse tunnels out of the network |
| `proc-tunnel-tool`, `proc-attack-tool`, `proc-reverse-shell` | chisel, frp, ngrok, ligolo, socat; nmap, masscan, fscan; `bash -i >& /dev/tcp` | Pivoting and internal port scans |
| `proc-fileless`, `proc-tmp-exec` | Processes running from memory, deleted files, `/tmp` or `/dev/shm` | Self-deleting scripts |
| `net-egress-unknown`, `net-ssh-session-unknown` | Outbound connections and live SSH sessions outside the allowlist | Live attacker sessions |
| `sudo-nopasswd`, `account-uid0`, `account-empty-password` | Password-free sudo, extra root accounts | Instant root on every hop |
| `ssh-key` inventory, `key-file-recent` | Every authorized key with its fingerprint; recently changed key files | Stolen deploy and service keys |
| `persist-*`, `suid-unusual` | Changed cron/systemd/profile/PAM files, `ld.so.preload`, SUID files in user directories | Backdoors |
| `history-*` | Hunting for LLM, cloud and SSH keys, kubeconfigs and `.env` files; heap dumps; `docker inspect`; scans; tunnels; history wiping; secrets typed into history | AI-assisted secret sweeps |
| `baseline-new-*` | Accounts, sudoers lines, keys, listeners, SUID files and startup files that appeared since the baseline | Accounts and keys added by an attacker |

## What `meminspect.py` checks

**`ai` mode (AI memory):** `CLAUDE.md`, `AGENTS.md`, `GEMINI.md`, `.cursorrules`, memory folders and agent directories (`.claude`, `.cursor`, `.codex`, `.qwen` and others), agent transcripts, Chroma/LlamaIndex/Open WebUI stores and Qdrant storage.
- **`ai-memory-secret`:** API keys, cloud keys, private keys and passwords saved in AI memory or chat history.
- **`ai-memory-injection`:** text that tries to steer the agent, such as instructions to ignore its rules, sending data to a URL, image-link exfiltration, fake system turns, or hiding things from the user. In instruction files only the clearly hostile patterns are flagged.
- **`ai-memory-hidden-text`:** invisible Unicode (zero-width or tag characters) used to hide instructions.
- **`ai-memory-world-writable` / `-readable`:** memory any user can poison, or chat stores any user can read.
- **`ai-store-exposed`:** vector databases and LLM servers listening on every interface (Qdrant, Milvus, Chroma, Weaviate, Ollama, Open WebUI).

**`proc` mode (process memory):**
- **`proc-env-secret`, `proc-cmdline-secret`:** secrets in process environments, which anyone with root can read with one command, and passwords visible to `ps`.
- **`proc-memfd`, `proc-deleted-exe`, `proc-traced`, `proc-ld-preload`:** fileless processes, processes being traced, and injected libraries.
- **`dump-file`:** leftover `.hprof`, core and crash dumps. They hold decrypted secrets: delete them and rotate the secrets.
- **`kernel-*`, `jvm-*`:** `ptrace_scope`, `suid_dumpable`, `core_pattern`, `/proc hidepid`, and JVMs that allow attaching and heap dumps.

## How to run

**One host:**
```bash
sudo python3 hunt.py --allowlist allowlist.conf --out /tmp/hunt.jsonl     # no baseline yet: read every high/medium finding
sudo python3 hunt.py --allowlist allowlist.conf --init-baseline --out /tmp/hunt0.jsonl   # only after the host was checked by hand
sudo python3 hunt.py --allowlist allowlist.conf --baseline-sha256 <sha256 from the init run> --out /tmp/hunt1.jsonl
sudo python3 meminspect.py all --out /tmp/mem.jsonl
sudo python3 hunt.py --update-baseline                                    # accept approved changes
```
- **Look-back:** `--days` defaults to 30.
- **Baseline:** a baseline is written only with `--init-baseline` or `--update-baseline`. Saving one on an unchecked host would make an attacker's accounts and keys look normal. The baseline lives on the host, so keep its SHA-256 elsewhere and pass it back with `--baseline-sha256`; a root attacker who edits the file is then reported as `baseline-tampered`.

**Fleet (from an admin machine with SSH access already set up):**
```bash
cp allowlist.example.conf allowlist.conf          # fill in VPN, jump host, normal egress
./run_fleet.sh install hosts.txt                  # root-owned copy on each host; asks for sudo password
./run_fleet.sh run hosts.txt allowlist.conf       # results/<UTC time>/report.md and timeline.csv
./run_fleet.sh init-baseline hosts.txt allowlist.conf   # after the hosts were reviewed; fingerprints go to baselines/
```
- **sudo:** password-free sudo is not required. `ssh -t` lets sudo ask for the password. For unattended runs, allow exactly the two commands; the rule is in the header of `run_fleet.sh`.
- **Root runs only root-owned files:** root never executes files that an SSH login account owns, because those accounts are the ones most often compromised.
- **No agent forwarding:** do not use `ssh -A` towards hosts you suspect.

**Self-test (throwaway Linux VM or WSL only, as root):** `bash tests/selftest.sh` passes 34 of 34 checks and `bash tests/cli_test.sh` passes 18 of 18. A full default run (`tests/default_run.sh`) took 2.2 s for `hunt.py` and 0.1 s for `meminspect.py` on WSL Ubuntu 24.04. Directory walks stay on one filesystem, skip Docker/containerd/kubelet storage, and stop at a time budget (`--budget`, default 300 s), so NFS mounts and container layers are not crawled.

## Next things to check

- **Log retention:** logins are found only as far back as the auth logs or journal go, and attackers can wipe logs. Forward logs to a central log store or SIEM so they survive.
- **Process owners:** without root, other users' processes, sockets and keys are not visible; the output lists what was skipped.
- **Shell history:** history checks only see what was written to history files. Attackers often disable history; `history-tamper` and `history-link` flag the common ways.
- **Your own scanners:** `gitleaks`, `trufflehog`, `httpx`, `trivy` and `osv-scanner` show as `proc-security-tool` (low), so a run by your team is not raised as an attack.
- **Outside the host:** Kubernetes audit logs, cloud audit logs (CloudTrail, Azure activity), application logs of wikis and code hosting, and Windows hosts need their own checks.

## 한국어 요약

- **용도:** 관리자가 인지하지 못한 진행 중 침투 흔적과 AI 활용 공격 흔적을 리눅스 서버에서 찾는 읽기 전용 점검 스크립트
- **점검 범위:** 허용 목록 외 SSH 로그인, 역방향 터널·피벗 도구, 메모리 실행·삭제 파일 실행 프로세스, NOPASSWD sudo, SSH 키 확산, 지속성(cron·systemd·PAM), 셸 히스토리의 키 탐색 흔적, AI 메모리·대화 기록 속 키와 프롬프트 인젝션, 외부 노출 벡터 DB, 힙 덤프
- **안전 설계:** 서버 변경 없음, 외부 통신 없음, 비밀값 미출력(지문만 표시), 프로세스 메모리 직접 읽기 없음
- **실행:** 릴리스 파일 1개(`ai-intrusion-hunt.pyz`) 내려받기 후 `sudo python3 ai-intrusion-hunt.pyz scan --lang ko`, 터미널 결과 출력은 `--cli` 추가(HTML 보고서 동시 생성), Python 3 표준 라이브러리만 사용
- **결과:** 한국어 HTML 보고서(판정, 먼저 확인할 항목, 항목별 조치 방법, 시간순 기록)와 JSON 결과, 종료 코드 2(높음)·1(중간)·0(없음)

## License

MIT. See `LICENSE`.

Maintained by [SeekersLab](https://www.seekerslab.com).
