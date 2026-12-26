#!/bin/bash
# Tries macOS's own power-budget switches on a Mac running without a battery.
# Each switch is applied, load-tested, then put back. Nothing is written to disk
# or firmware. EXPERIMENTAL: the Mac may switch off suddenly. Save your work.
#   sudo bash m4-unthrottle.sh              test every switch
#   sudo bash m4-unthrottle.sh hold NAME    keep one switch on until Ctrl-C
set -u
SECS=${SECS:-20}; REST=${REST:-20}; OUT=${OUT:-$PWD/ppm-state.txt}
[ "$(id -u)" = 0 ] || { echo "Run with sudo."; exit 1; }
for t in clang powermetrics ioreg; do command -v $t >/dev/null || { echo "$t not found (clang: xcode-select --install)"; exit 1; }; done
D=$(mktemp -d /tmp/m4unthrottle.XXXXXX) || exit 1
PIDS=(); TOOL=
stop(){ [ ${#PIDS[@]} -gt 0 ] && { kill "${PIDS[@]}" 2>/dev/null; wait "${PIDS[@]}" 2>/dev/null; }; PIDS=()
        [ -n "$TOOL" ] && { kill -INT "$TOOL" 2>/dev/null; wait "$TOOL" 2>/dev/null || grep RESTORE "$D/st"; }; TOOL=; }
trap 'stop; rm -rf "$D"' EXIT; trap 'exit 130' INT TERM

cat > "$D/t.c" <<'C'
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static volatile sig_atomic_t quit;
static void onsig(int s){(void)s;quit=1;}
static int put(io_service_t s,CFStringRef k,CFTypeRef v){
  CFMutableDictionaryRef d=CFDictionaryCreateMutable(NULL,0,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);
  CFDictionarySetValue(d,k,v); kern_return_t r=IORegistryEntrySetCFProperties(s,d); CFRelease(d);
  if(r)fprintf(stderr,"write refused: 0x%x\n",r); return r!=0;}
/* New value with the same shape (number, boolean or array) as the original. */
static CFTypeRef like(CFTypeRef o,int32_t v){
  CFTypeID t=CFGetTypeID(o);
  if(t==CFBooleanGetTypeID())return CFRetain(v?kCFBooleanTrue:kCFBooleanFalse);
  if(t!=CFNumberGetTypeID()&&t!=CFArrayGetTypeID())return NULL;
  CFNumberRef n=CFNumberCreate(NULL,kCFNumberSInt32Type,&v);
  if(t==CFNumberGetTypeID())return n;
  CFMutableArrayRef a=CFArrayCreateMutable(NULL,0,&kCFTypeArrayCallBacks);
  for(CFIndex i=0;i<CFArrayGetCount((CFArrayRef)o);i++)CFArrayAppendValue(a,n);
  CFRelease(n); return a;}
int main(int c,char**v){
  signal(SIGINT,onsig);signal(SIGTERM,onsig);signal(SIGHUP,onsig);
  io_service_t s=IOServiceGetMatchingService(kIOMainPortDefault,IOServiceMatching("ApplePassthroughPPM"));
  if(!s){puts("NOSERVICE");return 3;}
  CFStringRef k[8];CFTypeRef o[8];int n=0,bad=0;
  for(int i=1;i<c&&n<8&&!bad&&!quit;i++){
    char b[128];snprintf(b,sizeof b,"%s",v[i]);char*e=strchr(b,'=');if(!e){bad=1;break;}*e=0;
    k[n]=CFStringCreateWithCString(NULL,b,kCFStringEncodingUTF8);
    o[n]=IORegistryEntryCreateCFProperty(s,k[n],NULL,0);
    if(!o[n]){printf("MISSING %s\n",b);bad=1;break;}
    CFTypeRef w=like(o[n],atoi(e+1));
    if(!w){printf("BADTYPE %s\n",b);bad=1;break;}
    n++; /* counted before writing, so a partial write is also undone */
    bad=put(s,k[n-1],w);
    CFTypeRef r=IORegistryEntryCreateCFProperty(s,k[n-1],NULL,0);
    if(!bad&&(!r||!CFEqual(r,w))){printf("NOTAPPLIED %s\n",b);bad=1;}
    if(r)CFRelease(r); CFRelease(w);}
  if(!bad){puts("ACTIVE");fflush(stdout);while(!quit)usleep(100000);}
  while(n-->0)if(put(s,k[n],o[n])){puts("RESTORE FAILED - restart the Mac");bad=1;}
  return bad;}
C
clang -O2 "$D/t.c" -framework IOKit -framework CoreFoundation -o "$D/t" || exit 1

args(){ case $1 in
  baseline)  echo "UseBaselineSystemCapability=1";;
  freshcell) echo "UseFreshCellParamsForPmax=1";;
  syscap)    echo "OverrideSystemCapability=30000 UseOverrideSystemCapability=1";;
  both)      echo "UseFreshCellParamsForPmax=1 UseBaselineSystemCapability=1";;
  *) return 1;; esac; }
apply(){ local a; a=$(args "$1") || { echo "Unknown switch: $1"; return 1; }
  : > "$D/st"; "$D/t" $a > "$D/st" 2>&1 & TOOL=$!
  for _ in 1 2 3 4 5 6 7 8 9 10; do grep -q ACTIVE "$D/st" && return 0; kill -0 $TOOL 2>/dev/null || break; sleep 0.3; done
  grep -q ACTIVE "$D/st" && return 0
  wait $TOOL 2>/dev/null; TOOL=; return 1; }

if [ "${1:-}" = hold ]; then
  apply "${2:-}" || { cat "$D/st" 2>/dev/null; exit 1; }
  echo "$2 is on. Press Ctrl-C to turn it off."; wait $TOOL; exit; fi

{ sw_vers; sysctl -n hw.model; ioreg -lw0 -r -d 1 -c ApplePassthroughPPM; ioreg -lw0 -r -d 1 -c AppleCLPC; ioreg -lw0 | grep -iE "PPM|CPMS|CLPC|SystemCapab|pkg-" | cut -c1-2000 | head -500; } > "$OUT" 2>&1
measure(){ local n; n=$(sysctl -n hw.ncpu)
  for ((i=0;i<n;i++)); do yes >/dev/null & PIDS+=($!); done
  powermetrics --samplers cpu_power,thermal -i 1000 -n "$SECS" -o "$D/pm" >/dev/null 2>&1
  awk -v l="$1" -v skip=$((SECS/2)) '/Sampled system activity/{k++}
   k>skip&&/^P-Cluster HW active residency/{for(i=1;i<=NF;i++)if($i~/%$/){gsub(/%/,"",$i);p+=$i;c++;break}}
   k>skip&&/^CPU Power:/{m+=$3;q++}
   END{printf "%-10s P-cores %5.1f%%   CPU %6.0f mW\n",l,c?p/c:0,q?m/q:0}' "$D/pm"; }
echo "Baseline takes ${SECS}s, then ${REST}s of rest between tests."
measure none; stop
for s in baseline freshcell syscap both; do
  sleep "$REST"
  if apply $s; then measure $s; else printf '%-10s skipped: %s\n' $s "$(tr '\n' ' ' <"$D/st")"; fi
  stop
done
echo "A win = CPU power far above the 'none' row. Details saved to $OUT"
