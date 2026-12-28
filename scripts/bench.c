/* bench.c — sustained-throughput probe for the M4 throttle work.
 *
 * Spawns N compute threads (default QoS, so they land on P-cores first), each running a
 * tight FP+int loop for a fixed wall-clock window, and reports aggregate throughput in
 * Mops/s. Throughput is the honest "sustained P-core performance" metric: unlike
 * powermetrics' active-frequency field, a parked/braked core simply does less work, so a
 * lifted throttle shows up as more Mops/s. No privileges, nothing persisted.
 *
 *   bench [nthreads] [seconds]      default: 4 threads, 10 s
 */
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

static volatile int stop;
static _Atomic uint64_t total;

static double now(void){ struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t);
    return t.tv_sec + t.tv_nsec / 1e9; }

static void *work(void *arg){
    (void)arg;
    uint64_t n = 0; double x = 1.0000001, a = 3.0;
    while (!stop){
        /* ~1000 ops per inner iter; keeps the core genuinely busy (FP + int) */
        for (int i = 0; i < 1000; i++){ x = x * 1.0000001 + a; a = a * 0.9999999 + x; }
        if (x == 0.0) a += 1;          /* defeat dead-code elimination */
        n++;
    }
    atomic_fetch_add(&total, n);
    return NULL;
}

int main(int c, char **v){
    int nt = c > 1 ? atoi(v[1]) : 4;
    double secs = c > 2 ? atof(v[2]) : 10.0;
    if (nt < 1) nt = 1;

    pthread_t *th = calloc(nt, sizeof *th);
    double t0 = now();
    for (int i = 0; i < nt; i++) pthread_create(&th[i], NULL, work, NULL);

    struct timespec s = { (time_t)secs, (long)((secs - (time_t)secs) * 1e9) };
    nanosleep(&s, NULL);
    stop = 1;
    for (int i = 0; i < nt; i++) pthread_join(th[i], NULL);
    double dt = now() - t0;

    /* 1 inner iter = 1000 loop passes, ~4 flops each -> report loop-passes as "ops" */
    double mops = (double)total * 1000.0 / dt / 1e6;
    printf("%d threads  %.1fs  %.0f Mops/s\n", nt, dt, mops);
    free(th);
    return 0;
}
