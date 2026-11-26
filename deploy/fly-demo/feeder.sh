#!/bin/sh
# Pushes made-up hosts to the demo's push source every 30 s, with values
# that drift so the dashboard has something to show: a full disk, a busy
# database, a memory-hungry web node, a Windows server and a NAS.
URL=http://127.0.0.1:8090/ingest/v1/sources/fleet
i=0
while true; do
  i=$((i + 1))
  w=$((i % 12))          # 0..11, a slow saw
  b=$(( (i / 3) % 6 ))   # 0..5
  curl -s -o /dev/null -X POST "$URL" -H "Authorization: Bearer $PUSH_TOKEN" -H "Content-Type: application/json" -d "{\"hosts\":[
 {\"host\":\"db-01\",\"cpu_pct\":$((84 + w)),\"memory_pct\":72,\"memory_used_bytes\":24696061952,\"memory_total_bytes\":34359738368,\"io_pct\":$((35 + w * 2)),\"io_device\":\"nvme0n1\",
  \"disks\":[{\"mount\":\"/\",\"used_pct\":58,\"size_bytes\":107374182400,\"used_bytes\":62277025792,\"avail_bytes\":45097156608},
             {\"mount\":\"/var/lib/postgresql\",\"used_pct\":$((88 + b)),\"inodes_used_pct\":21,\"size_bytes\":536870912000,\"used_bytes\":$(( (88 + b) * 5368709120 )),\"avail_bytes\":$(( (12 - b) * 5368709120 ))}]},
 {\"host\":\"web-01\",\"cpu_pct\":$((20 + w)),\"memory_pct\":$((86 + b)),\"io_pct\":4,\"disks\":[{\"mount\":\"/\",\"used_pct\":41}]},
 {\"host\":\"web-02\",\"cpu_pct\":$((18 + w)),\"memory_pct\":63,\"io_pct\":3,\"disks\":[{\"mount\":\"/\",\"used_pct\":39}]},
 {\"host\":\"win-app-01\",\"cpu_pct\":$((30 + b * 3)),\"memory_pct\":67,\"disks\":[{\"mount\":\"/C:\",\"used_pct\":71},{\"mount\":\"/D:\",\"used_pct\":$((83 + b))}]},
 {\"host\":\"nas-01\",\"memory_pct\":34,\"disks\":[{\"mount\":\"/volume1\",\"used_pct\":77,\"size_bytes\":8796093022208,\"used_bytes\":6773000000000,\"avail_bytes\":2023093022208}]},
 {\"host\":\"build-01\",\"cpu_pct\":$((50 + w * 4)),\"memory_pct\":48,\"io_pct\":$((10 + w * 5)),\"disks\":[{\"mount\":\"/\",\"used_pct\":66},{\"mount\":\"/var/cache\",\"used_pct\":52}]}]}"
  sleep 30
done
