#!/usr/bin/env bash
# 启动/停止本地实验实例
#   ./tests/run-app.sh start  [port] [lock_seconds] [session_seconds]
#   ./tests/run-app.sh stop   [port]
# 正式配置（验收推荐）：port=8080 lock=600 session=900
# 测试配置（便于验证到期解锁与会话超时）：port=8081 lock=10 session=15
set -e
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"
CMD="$1"; PORT="${2:-8080}"; LOCK="${3:-600}"; SESS="${4:-900}"

stop_app() {
  powershell -NoProfile -Command "Get-CimInstance Win32_Process -Filter \"Name='java.exe'\" | Where-Object { \$_.CommandLine -like '*crowdfunding-0.0.1.jar*' -and \$_.CommandLine -like '*server.port=$PORT*' } | ForEach-Object { Stop-Process -Id \$_.ProcessId -Force }" >/dev/null 2>&1 || true
}

case "$CMD" in
  start)
    stop_app
    mkdir -p logs
    SECURITY_LOCK_SECONDS=$LOCK SECURITY_SESSION_SECONDS=$SESS SERVER_PORT=$PORT \
      nohup java -Xms64m -Xmx512m -XX:+UseSerialGC -Dfile.encoding=UTF-8 -Dserver.port=$PORT \
      -jar target/crowdfunding-0.0.1.jar > "logs/app-$PORT.log" 2>&1 &
    echo "started on port $PORT (lock=${LOCK}s session=${SESS}s), log: logs/app-$PORT.log"
    ;;
  stop)
    stop_app
    echo "stopped port $PORT"
    ;;
  *)
    echo "usage: $0 {start|stop} [port] [lock_seconds] [session_seconds]"; exit 2;;
esac
