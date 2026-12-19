#!/bin/bash
# Run on macOS with Docker Desktop. The privileged part runs in a disposable
# container with fake users and no host mounts, credentials or network.
set -euo pipefail
cd "$(dirname "$0")/.."
plist=deploy/com.local.safe-server-opsd.plist
get() { /usr/bin/plutil -extract "$1" raw -o - "$plist"; }
/usr/bin/plutil -lint "$plist"
test "$(get Label)" = com.local.safe-server-opsd
test "$(get RunAtLoad)" = true
test "$(get KeepAlive)" = true
test "$(get Umask)" = 63
test "$(get ProgramArguments.0)" = /usr/bin/env
test "$(get ProgramArguments.1)" = -i
test "$(get ProgramArguments.2)" = /usr/bin/ruby
test "$(get ProgramArguments.3)" = --disable=all
test "$(get ProgramArguments.4)" = -e
program=$(get ProgramArguments.5)
/usr/bin/env -i /usr/bin/ruby --disable=all -c -e "$program"

docker run --rm -i --network none --security-opt no-new-privileges \
    ruby:3.3-alpine /bin/sh -seu -- "$program" <<'CONTAINER'
addgroup -g 1501 opsclients
adduser -D -H -s /bin/false -u 455 -G opsclients sshops
ln -s /usr/local/bin/ruby /usr/bin/ruby
home=/Users/sshops
run=/var/run/sshops
logs=$home/.local/state/opsd
mkdir -p "$home/.local/bin"
chown -R sshops:opsclients "$home"
cat >"$home/.local/bin/opsd" <<'STUB'
#!/usr/bin/ruby --disable=all
abort unless [Process.uid, Process.euid] == [455, 455]
abort unless [Process.gid, Process.egid] == [1501, 1501] && Process.groups == [1501]
abort unless ENV.values_at('HOME', 'USER', 'LOGNAME') == ['/Users/sshops', 'sshops', 'sshops']
abort unless ARGV == ['--config', '/Users/sshops/.local/config/opsd/opsd.conf']
begin
  Process::Sys.setuid(0)
  abort 'regained root'
rescue Errno::EPERM
end
puts Process.pid
warn 'started'
STUB
chmod 755 "$home/.local/bin/opsd"
umask 077
start() {
    /usr/bin/env -i /usr/bin/ruby --disable=all -e "$1" &
    pid=$!
    wait "$pid"
    test "$(tail -1 "$logs/opsd.stdout.log")" = "$pid"
    test "$(stat -c '%u:%g:%a' "$run")" = 455:1501:750
    test "$(stat -c '%u:%g:%a' "$logs/opsd.stderr.log")" = 455:1501:600
}
start "$1"
chown root:root "$run"
chmod 777 "$run"
start "$1"
test "$(grep -c '^started$' "$logs/opsd.stderr.log")" = 2
rmdir "$run"
mkdir -m 700 /protected
ln -s /protected "$run"
if /usr/bin/env -i /usr/bin/ruby --disable=all -e "$1" 2>/dev/null; then
    echo 'Accepted a symlink as the socket directory' >&2
    exit 1
fi
test "$(stat -c '%u:%g:%a' /protected)" = 0:0:700
unlink "$run"
touch "$run"
if /usr/bin/env -i /usr/bin/ruby --disable=all -e "$1" 2>/dev/null; then
    echo 'Accepted a plain file as the socket directory' >&2
    exit 1
fi
test "$(stat -c '%u:%g:%a' "$run")" = 0:0:600
test "$(grep -c '^started$' "$logs/opsd.stderr.log")" = 2
echo 'Passed cold start, restart, permissions, PID handoff and unsafe path refusal'
CONTAINER

# Simulate an OS refusal to drop UID. No logs or files under the service
# account may be created by the still-privileged launcher.
docker run --rm -i --network none --security-opt no-new-privileges --cap-drop SETUID \
    ruby:3.3-alpine /bin/sh -seu -- "$program" <<'CONTAINER'
addgroup -g 1501 opsclients
adduser -D -H -s /bin/false -u 455 -G opsclients sshops
if /usr/bin/env -i /usr/local/bin/ruby --disable=all -e "$1" 2>/tmp/error; then
    echo 'Continued after failing to drop privileges' >&2
    exit 1
fi
grep -q 'setuid.*Errno::EPERM' /tmp/error
test ! -e /Users/sshops
echo 'Passed failed-privilege-drop check'
CONTAINER
