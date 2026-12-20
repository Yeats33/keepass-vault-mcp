#!/bin/bash
# grant_lab 断网可重复运行脚本。
# 用法：./run.sh probe | feasibility | test [inject-failure] | regress | all [inject-failure]
#   probe        阶段 1：内核禁换出能力探测（输出带 result=PASS/FAIL 的判定）
#   feasibility  阶段 2：钉住复用、派生密钥保存、fork 共享秘密内存、pty 关回显
#   test         阶段 3：可控时钟单元测试 + 多进程集成测试（合成 KDBX、随机密钥）
#   regress      阶段 4：原 approval_lab 三轮回归（72/103/129），与原记录 JSON 逐字段比对
#   all          依次执行四个阶段，输出写入 evidence/（只含布尔值、计数与状态，不含秘密），
#                并写 evidence/summary.json 汇总
#   inject-failure  只可跟在 test/all 后的负对照：注入一条必然失败的检查并跳过集成测试，
#                   用来证明检查失败时退出码非零；all 的输出写入 evidence/negative-control/，不覆盖正式证据。
# 退出码：全部检查通过为 0；任一阶段判定非 PASS、stderr 非空或进程非零退出为 1；用法错误为 2。
# 全部运行在 bubblewrap 中：无网络（仅 lo）、清空环境、只读挂载代码与依赖、/scratch 为随沙箱销毁的 tmpfs。
set -euo pipefail
umask 077
ulimit -c 0
# 仅对本进程树提高可锁定内存上限，使 mlockall 能锁住 Argon2 的 64 MiB 工作区；不改系统配置。
ulimit -l 4194304
cd -- "$(dirname -- "$0")"
(( $# <= 2 )) || exit 2
mode=${1-all}
case "${2-}" in
    "") role=test ;;
    inject-failure)
        [[ $mode == test || $mode == all ]] || exit 2
        role=test-inject ;;
    *) exit 2 ;;
esac
python=/usr/bin/python3.13
deps=../.venv/lib/python3.13/site-packages
mounts=()
for library in Cryptodome _argon2_cffi_bindings _cffi_backend.cpython-313-x86_64-linux-gnu.so argon2 cffi construct importlib_metadata lazy_importer lxml pycparser pykeepass pykeepass-4.2.0.dist-info zipp; do
    test -e "$deps/$library" && test ! -L "$deps/$library" || exit 2
    mounts+=(--ro-bind "$deps/$library" "/deps/$library")
done
for file in main.py secure.py clock.py grant.py reuse.py fixture.py approver.py service.py checks.py unit.py probe.py feasibility.py; do
    test -f "$file" && test ! -L "$file" || exit 2
    mounts+=(--ro-bind "$file" "/app/$file")
done
for file in crypto.py protocol.py reviewer.py main.py; do
    test -f "../approval_lab/$file" && test ! -L "../approval_lab/$file" || exit 2
    mounts+=(--ro-bind "../approval_lab/$file" "/approval/$file")
done
test -f ../vault.py && test ! -L ../vault.py || exit 2
mounts+=(--ro-bind ../vault.py /approval/vault.source)

sandbox() {
    /usr/bin/timeout -k 5 900 /usr/bin/bwrap --unshare-all --new-session --die-with-parent \
        --clearenv --setenv HOME /empty --setenv LC_ALL C.UTF-8 --setenv MALLOC_ARENA_MAX 2 --cap-drop ALL \
        --ro-bind "$python" "$python" \
        --ro-bind /usr/lib/python3.13 /usr/lib/python3.13 \
        --ro-bind /usr/lib/python3/dist-packages/cryptography /deps/cryptography \
        --ro-bind /usr/lib/x86_64-linux-gnu /usr/lib/x86_64-linux-gnu \
        --symlink usr/lib /lib --ro-bind /usr/lib64 /usr/lib64 --symlink usr/lib64 /lib64 \
        "${mounts[@]}" --proc /proc --dev /dev --dir /empty --perms 0700 --tmpfs /scratch --chdir /scratch \
        "$python" -IBS /app/main.py "$1" </dev/null
}

# 原 approval_lab 三轮回归：原脚本权限为 0644 且只读复用、不改权限，故显式交给 bash 执行。
# 每轮记录 stdout JSON、stderr 与退出码；汇总要求与原记录 JSON 完全相同、检查数为 72/103/129、
# 判定 PASS、stderr 为空且退出码为 0，任一不满足即 FAIL 并返回非零。
regress() {
    local out=$1 round rc status=0
    for round in 1 2 3; do
        rc=0
        /bin/bash ../approval_lab/run.sh "$round" > "$out/regress-round$round.json" \
            2> "$out/regress-round$round.stderr" || rc=$?
        printf '%s\n' "$rc" > "$out/regress-round$round.rc"
    done
    "$python" -IBS - "$out" <<'EOF' || status=1
import json
import sys

out = sys.argv[1]
expected_checks = {1: 72, 2: 103, 3: 129}
result = {}
for round_number, checks in expected_checks.items():
    prefix = f"{out}/regress-round{round_number}"
    try:
        with open(prefix + ".json") as handle:
            actual = json.load(handle)
    except (OSError, ValueError):
        actual = {}
    with open(f"../approval_lab/round{round_number}.json") as handle:
        recorded = json.load(handle)
    with open(prefix + ".stderr", "rb") as handle:
        stderr_empty = handle.read() == b""
    with open(prefix + ".rc") as handle:
        exit_code = int(handle.read().strip() or "-1")
    equals_recorded = actual == recorded
    result[f"round{round_number}"] = {
        "checks": actual.get("checks"), "result": actual.get("result"), "exit_code": exit_code,
        "equals_recorded": equals_recorded, "stderr_empty": stderr_empty,
        "ok": (equals_recorded and actual.get("checks") == checks and actual.get("result") == "PASS"
               and stderr_empty and exit_code == 0)}
result["result"] = "PASS" if all(item["ok"] for item in result.values()) else "FAIL"
print(json.dumps(result, sort_keys=True))
sys.exit(0 if result["result"] == "PASS" else 1)
EOF
    return "$status"
}

# 一个阶段：stdout（判定 JSON）、stderr、退出码分别落盘，返回该阶段退出码。
stage() {
    local out=$1 name=$2 role=$3 rc=0
    if [[ $role == regress ]]; then
        regress "$out" > "$out/$name.json" 2> "$out/$name.stderr" || rc=$?
    else
        sandbox "$role" > "$out/$name.json" 2> "$out/$name.stderr" || rc=$?
    fi
    printf '%s\n' "$rc" > "$out/$name.rc"
    return "$rc"
}

status=0
case "$mode" in
    probe|feasibility)
        [[ $role == test ]] || exit 2
        sandbox "$mode" || status=$? ;;
    test)
        sandbox "$role" || status=$? ;;
    regress)
        [[ $role == test ]] || exit 2
        mkdir -p evidence
        regress evidence || status=$? ;;
    all)
        out=evidence
        [[ $role == test ]] || out=evidence/negative-control
        mkdir -p "$out"
        stage "$out" stage1-probe probe || status=1
        stage "$out" stage2-feasibility feasibility || status=1
        stage "$out" stage3-checks "$role" || status=1
        stage "$out" stage4-regress regress || status=1
        # 汇总：每个阶段都必须判定 PASS、stderr 为空、退出码为 0。
        "$python" -IBS - "$out" <<'EOF' | tee "$out/summary.json" || status=1
import json
import sys

out = sys.argv[1]
summary = {}
for name in ("stage1-probe", "stage2-feasibility", "stage3-checks", "stage4-regress"):
    try:
        with open(f"{out}/{name}.json") as handle:
            result = json.load(handle).get("result")
    except (OSError, ValueError, AttributeError):
        result = None
    with open(f"{out}/{name}.stderr", "rb") as handle:
        stderr_empty = handle.read() == b""
    with open(f"{out}/{name}.rc") as handle:
        exit_code = int(handle.read().strip() or "-1")
    summary[name] = {"result": result, "stderr_empty": stderr_empty, "exit_code": exit_code,
                     "ok": result == "PASS" and stderr_empty and exit_code == 0}
summary["result"] = "PASS" if all(item["ok"] for item in summary.values()) else "FAIL"
print(json.dumps(summary, sort_keys=True))
sys.exit(0 if summary["result"] == "PASS" else 1)
EOF
        ;;
    *) exit 2 ;;
esac
exit "$status"
