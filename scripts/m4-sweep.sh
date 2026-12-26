#!/bin/bash
# Finds which load pattern gets the most work done on a power-limited Mac.
# Read-only: changes no system settings. Run: sudo bash m4-sweep.sh
# Optional: SECS=40 REST=30 sudo -E bash m4-sweep.sh
SECS=${SECS:-40}; REST=${REST:-30}
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
command -v perl >/dev/null || { echo "perl not found."; exit 1; }
command -v powermetrics >/dev/null || { echo "powermetrics not found."; exit 1; }
D=$(mktemp -d /tmp/m4sweep.XXXXXX) || exit 1
PIDS=()
cleanup(){ [ ${#PIDS[@]} -gt 0 ] && kill "${PIDS[@]}" 2>/dev/null; rm -rf "$D"; }
trap cleanup EXIT; trap 'exit 130' INT TERM

# One worker: busy for duty% of every 200 ms, prints loops completed.
WORK='use Time::HiRes qw(time sleep); my($s,$d)=@ARGV; my $end=time+$s; my $n=0; my $x=1;
while((my $t=time)<$end){ my $on=$t+0.2*$d/100;
  while(time<$on){ for(1..20000){$x=($x*1103515245+12345)%2147483648} $n++ }
  sleep(0.2*(100-$d)/100) if $d<100; } print "$n\n";'

printf '%-8s %-6s %12s %10s %9s %s\n' threads duty work/s P-core% CPU_mW thermal
for c in "1 100" "2 100" "4 100" "10 100" "1 50" "2 50" "4 25" "4 50"; do
  set -- $c; n=$1; duty=$2
  sleep "$REST"; rm -f "$D"/*; PIDS=()
  powermetrics --samplers cpu_power,thermal -i 1000 -n "$SECS" -o "$D/pm.txt" >/dev/null 2>&1 & PIDS+=($!)
  for ((i=0;i<n;i++)); do perl -e "$WORK" "$SECS" "$duty" > "$D/w$i" & PIDS+=($!); done
  wait "${PIDS[@]}" 2>/dev/null; PIDS=()
  w=$(cat "$D"/w* | awk -v s="$SECS" '{t+=$1} END{printf "%.1f",t/s}')
  # Averages skip the first quarter, so the initial burst is not counted.
  awk -v skip=$((SECS/4)) -v n="$n" -v d="$duty" -v w="$w" '
    /Sampled system activity/{k++}
    k>skip && /^P-Cluster HW active residency/{for(i=1;i<=NF;i++) if($i ~ /%$/){gsub(/%/,"",$i);p+=$i;c++;break}}
    k>skip && /^CPU Power:/{m+=$3;q++}
    /Current pressure level/{th[$NF]=1}
    END{for(t in th)s=s t " "; printf "%-8s %-6s %12s %10s %9s %s\n",n,d"%",w,(c?sprintf("%.1f",p/c):"n/a"),(q?sprintf("%.0f",m/q):"n/a"),s}' "$D/pm.txt"
done
echo "Highest work/s = most useful sustained pattern."
