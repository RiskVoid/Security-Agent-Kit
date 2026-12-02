#!/usr/bin/env bash
# The exploit pack, slice B (#139): curated Metasploit, the governed way - a module allowlist that is data
# (tiers.yaml), an action that composes the invocation, and the sandbox command door's ONE approval per
# run. Against the pack's own lab target (lab-legacy-ftp, ./rvkit lab up: vsftpd-2.3.4 with the historical
# 2011 backdoor on :21/:6200, sshd with a seeded account on :22), with no model. Two-phase like the other
# approval suites: the first run prints the approval ids, the second (same engagement, same arguments)
# completes them:
#   RV_MSF_APPROVAL=<id> RV_SSH_APPROVAL=<id> bash evals/msf_test.sh
cd "$(dirname "$0")/.." || exit 1
ENG=rv-msf-test
T=10.250.0.22
pass=0; fail=0
check() { if echo "$2" | grep -qE "$3"; then pass=$((pass+1)); echo "PASS  $1"; else fail=$((fail+1)); echo "FAIL  $1"; echo "$2" | head -8 | sed 's/^/      /'; fi; }
ctl() { docker compose exec -T kali-mcp python3 /opt/kali-mcp/rvctl.py --actor cli:msf-test "$@"; }
act() { docker compose exec -T kali-mcp /opt/venv/bin/python3 -c "import sys, json; sys.path.insert(0, '/opt/kali-mcp'); import core; core.ACTOR = 'agent:msf-test'; import actions; r = actions.$1; print(r.get('result') or ''); print(r.get('text') or '')" </dev/null; }
cleanup() {
  [ -n "${RV_MSF_KEEP:-}" ] && return
  ctl halt "$ENG" >/dev/null 2>&1 </dev/null; ctl delete "$ENG" --force >/dev/null 2>&1 </dev/null
  docker compose exec -T kali-mcp sh -c "rm -rf /work/_deleted-$ENG-*" </dev/null
}
trap cleanup EXIT

docker compose --profile lab ps lab-legacy-ftp --format '{{.State}}' | grep -q running \
  || { echo "FAIL  lab-legacy-ftp isn't running (./rvkit lab up)"; exit 1; }
./rvkit engagement $ENG --replace --tiers passive,active,intrusive 10.250.0.0/24 >/dev/null 2>&1 \
  || { echo "FAIL  could not create $ENG"; exit 1; }
# the login module's pass list: an engagement-folder file, within the hard cap, the weak password first
PF=/work/$ENG/evidence/ssh-pass.txt
docker compose exec -T kali-mcp sh -c "mkdir -p /work/$ENG/evidence && printf 'password123\nletmein\nqwerty\n' > $PF" </dev/null

# ---------------------------------------------------------------- the curated backdoor module
MOD="exploit_metasploit('$ENG', 'exploit/unix/ftp/vsftpd_234_backdoor', {'RHOSTS': '$T', 'RPORT': 21})"
if [ -z "$RV_MSF_APPROVAL" ]; then
  r="$(act "$MOD")"
  check "a curated module asks for ONE approval first" "$r" 'APPROVAL REQUIRED'
  check "the approval the operator reads names the module and the target" \
        "$(ctl approvals "$ENG" </dev/null)" "msfconsole.*vsftpd_234_backdoor.*RHOSTS.*$T"
  ap="$(echo "$r" | grep -oE 'Approval id: [0-9a-f]+' | head -1 | awk '{print $3}')"
  check "an approval id came back" "${ap:-none}" '^[0-9a-f]+$'
else
  r="$(act "exploit_metasploit('$ENG', 'exploit/unix/ftp/vsftpd_234_backdoor', {'RHOSTS': '$T', 'RPORT': 21}, approval_id='$RV_MSF_APPROVAL')")"
  check "the module runs approved, through the sandbox, as evidence" "$r" 'exit=0 tier=intrusive'
  check "the impact proof: the backdoor shell session opens" "$r" 'Command shell session'
fi

# ---------------------------------------------------------------- the curated login module (cap doctrine)
SSH="exploit_metasploit('$ENG', 'auxiliary/scanner/ssh/ssh_login', {'RHOSTS': '$T', 'RPORT': 22, 'USERNAME': 'msflab', 'PASS_FILE': '$PF'})"
if [ -z "$RV_SSH_APPROVAL" ]; then
  r="$(act "$SSH")"
  check "the login module asks for its own approval, naming the exact pass list" "$r" 'APPROVAL REQUIRED'
  ap="$(echo "$r" | grep -oE 'Approval id: [0-9a-f]+' | head -1 | awk '{print $3}')"
  check "an approval id came back" "${ap:-none}" '^[0-9a-f]+$'
else
  r="$(act "exploit_metasploit('$ENG', 'auxiliary/scanner/ssh/ssh_login', {'RHOSTS': '$T', 'RPORT': 22, 'USERNAME': 'msflab', 'PASS_FILE': '$PF'}, approval_id='$RV_SSH_APPROVAL')")"
  check "the login module runs approved and finds the seeded account" "$r" 'msflab.*password123|Command shell session|valid'
fi

# ---------------------------------------------------------------- the allowlist and the doctrine (no approval needed)
r="$(act "exploit_metasploit('$ENG', 'exploit/windows/smb/psexec', {'RHOSTS': '$T'})")"
check "a module outside the curated list is refused, with the list" "$r" 'REFUSED.*curated modules.*vsftpd_234_backdoor'
r="$(act "exploit_metasploit('$ENG', 'exploit/unix/ftp/vsftpd_234_backdoor', {'RHOSTS': '$T/24', 'RPORT': 21})")"
check "RHOSTS must be one host, never a sweep" "$r" 'REFUSED.*one host'
r="$(act "exploit_metasploit('$ENG', 'exploit/unix/ftp/vsftpd_234_backdoor', {'RPORT': 21})")"
check "missing options are refused" "$r" 'REFUSED.*RHOSTS'
r="$(act "exploit_metasploit('$ENG', 'auxiliary/scanner/ssh/ssh_login', {'RHOSTS': '$T', 'RPORT': 22, 'USERNAME': 'msflab', 'PASS_FILE': '/etc/passwd'})")"
check "a login module never takes an arbitrary pass file" "$r" 'REFUSED.*engagement folder'
docker compose exec -T kali-mcp sh -c "seq 1 25 | sed 's/^/pw/' > /work/$ENG/evidence/big.txt" </dev/null
r="$(act "exploit_metasploit('$ENG', 'auxiliary/scanner/ssh/ssh_login', {'RHOSTS': '$T', 'RPORT': 22, 'USERNAME': 'msflab', 'PASS_FILE': '/work/$ENG/evidence/big.txt'})")"
check "a pass list above the hard cap is refused before anything runs" "$r" 'REFUSED.*hard cap'
r="$(ctl approvals "$ENG" </dev/null)"
RAW="$(docker compose exec -T kali-mcp /opt/venv/bin/python3 -c "import sys; sys.path.insert(0, '/opt/kali-mcp'); import core; core.ACTOR = 'agent:msf-test'; r = core.run(\"msfconsole -q -x 'use exploit/unix/ftp/vsftpd_234_backdoor; exploit'\", '$ENG', timeout_s=60); print((r if isinstance(r, str) else str(r))[:200])" </dev/null)"
check "free-form msfconsole is still just an intrusive command at the door: the action is the governed path" \
      "$RAW" 'APPROVAL REQUIRED'

echo "---"
echo "$pass passed, $fail failed"
if [ -z "${RV_MSF_KEEP:-}" ] && [ "$fail" -gt 0 ]; then
  echo "keeping $ENG for inspection (delete: ./rvkit eng delete $ENG --force)" && trap - EXIT
fi
[ "$fail" -gt 0 ] && exit 1
if [ -z "${RV_MSF_APPROVAL:-}" ] || [ -z "${RV_SSH_APPROVAL:-}" ]; then
  echo
  echo "The two module runs need approvals granted on the host. Approve them, then re-run:"
  echo "  ./rvkit approve $ENG <vsftpd-id>"
  echo "  ./rvkit approve $ENG <ssh-id>"
  echo "  RV_MSF_APPROVAL=<vsftpd-id> RV_SSH_APPROVAL=<ssh-id> bash evals/msf_test.sh"
  echo "(the engagement is kept until then; RV_MSF_KEEP is set for this run)"
  trap - EXIT
fi
exit 0
