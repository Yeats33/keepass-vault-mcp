"""grant_lab 进程入口：按角色分派。命令行只含角色名，不含任何秘密；
异常只输出类型名与 /app 内文件名和行号，不输出消息内容。"""
import logging
import os
import sys
import traceback

sys.path[:0] = ["/app", "/deps"]
logging.disable(logging.CRITICAL)


def main():
    if os.getcwd() != "/scratch" or __file__ != "/app/main.py" or not sys.flags.isolated:
        raise RuntimeError
    os.umask(0o077)
    role = sys.argv[1]
    # 检查类角色以退出状态报告结果：全部通过为 0，任一检查失败为 1（run.sh 据此汇总）。
    if role in ("test", "test-inject"):
        import checks
        sys.exit(0 if checks.run(inject=role == "test-inject") else 1)
    elif role == "make":
        import fixture
        fixture.make()
    elif role == "approver":
        import approver
        approver.serve()
    elif role == "service":
        import service
        service.serve()
    elif role == "probe":
        import probe
        sys.exit(0 if probe.main() else 1)
    elif role == "feasibility":
        import feasibility
        sys.exit(0 if feasibility.main() else 1)
    else:
        raise RuntimeError


if __name__ == "__main__":
    try:
        main()
    except Exception as failure:
        print(type(failure).__name__, file=sys.stderr)
        for frame, line in traceback.walk_tb(sys.exc_info()[2]):
            name = frame.f_code.co_filename
            if name.startswith("/app/"):
                print(os.path.basename(name), line, file=sys.stderr)
        sys.exit(1)
