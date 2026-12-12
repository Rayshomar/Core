#!/bin/sh
# Report cumulative CPU time and peak memory of this CI job container.
# PostgreSQL and other service containers have separate cgroups.

cpu_usec=
memory_bytes=
source=unavailable

if [ -r /sys/fs/cgroup/cpu.stat ]; then
  while read -r name value; do
    if [ "$name" = usage_usec ]; then cpu_usec=$value; break; fi
  done < /sys/fs/cgroup/cpu.stat
fi
if [ -r /sys/fs/cgroup/memory.peak ]; then
  read -r memory_bytes < /sys/fs/cgroup/memory.peak
fi
if [ -n "$cpu_usec" ] && [ -n "$memory_bytes" ]; then
  source=cgroup-v2
else
  if [ -r /sys/fs/cgroup/cpuacct/cpuacct.usage ]; then
    read -r cpu_nsec < /sys/fs/cgroup/cpuacct/cpuacct.usage
    cpu_usec=$((cpu_nsec / 1000))
  fi
  if [ -r /sys/fs/cgroup/memory/memory.max_usage_in_bytes ]; then
    read -r memory_bytes < /sys/fs/cgroup/memory/memory.max_usage_in_bytes
  fi
  if [ -n "$cpu_usec" ] && [ -n "$memory_bytes" ]; then source=cgroup-v1; fi
fi

if [ "$source" = unavailable ]; then
  echo 'CI resources: unavailable (cgroup CPU or memory counters not exposed)'
  exit 0
fi

# One decimal place is enough for comparison across jobs.
cpu_tenths=$((cpu_usec / 100000))
memory_tenths=$((memory_bytes * 10 / 1048576))
printf 'CI resources: cpu_time_seconds=%d.%d peak_memory_mib=%d.%d source=%s\n' \
  "$((cpu_tenths / 10))" "$((cpu_tenths % 10))" \
  "$((memory_tenths / 10))" "$((memory_tenths % 10))" "$source"
