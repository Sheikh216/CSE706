#include <stdio.h>

void get_cpu_times(unsigned long long *total, unsigned long long *idle) {
    FILE *fp = fopen("/proc/stat", "r");
    if (!fp) return;

    char label[5];
    unsigned long long user, nice, system, idle_time;
    unsigned long long iowait, irq, softirq, steal;

    fscanf(fp, "%s %llu %llu %llu %llu %llu %llu %llu %llu",
           label, &user, &nice, &system, &idle_time,
           &iowait, &irq, &softirq, &steal);

    fclose(fp);

    *idle = idle_time + iowait;
    *total = user + nice + system + idle_time +
             iowait + irq + softirq + steal;
}