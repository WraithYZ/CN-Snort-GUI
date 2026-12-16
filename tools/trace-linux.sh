#!/usr/bin/env bash
# Snort 中文面板 · Linux 端溯源采集脚本
# 用途：在 Linux（Kali / Debian / Ubuntu / Rocky / CentOS）上采集"本机"的连接与进程对应关系，
#       输出与 Windows 版面板 --trace 同款中文报告。
# 原则：只读本机数据，不向任何地址发包、不扫描、不回连。
# 用法：
#   sudo bash trace-linux.sh              # 采一次
#   sudo bash trace-linux.sh -w 5         # 每 5 秒刷一次（Ctrl+C 退出）
#   sudo bash trace-linux.sh -o out.txt   # 同时存文件
# 权限：非 root 也能跑，但只能看到"当前用户的"进程；要看全部连接的进程归属必须 root。
# 本工具仅供学习参考。

set -u

INTERVAL=0
OUTFILE=""
while [ $# -gt 0 ]; do
  case "$1" in
    -w) INTERVAL="${2:-5}"; shift 2 ;;
    -o) OUTFILE="${2:-}"; shift 2 ;;
    -h|--help) sed -n '2,14p' "$0"; exit 0 ;;
    *) shift ;;
  esac
done

hex2dec() { printf '%d' "0x$1" 2>/dev/null || echo 0; }

# /proc/net/tcp 的地址是小端十六进制
hex2ip4() {
  local h="$1"
  printf '%d.%d.%d.%d' "$((16#${h:6:2}))" "$((16#${h:4:2}))" "$((16#${h:2:2}))" "$((16#${h:0:2}))"
}

hex2ip6() {
  local h="$1" out="" i g
  for i in 0 1 2 3 4 5 6 7; do
    g="${h:$((i*8)):8}"
    out="$out$(printf '%x' "$((16#${g:6:2}${g:4:2}${g:2:2}${g:0:2}))")"
    [ $i -lt 7 ] && out="$out:"
  done
  echo "$out"
}

tcp_state() {
  case "$1" in
    01) echo ESTAB ;; 02) echo SYN-SENT ;; 03) echo SYN-RECV ;; 04) echo FIN-WAIT1 ;;
    05) echo FIN-WAIT2 ;; 06) echo TIME-WAIT ;; 07) echo CLOSE ;; 08) echo CLOSE-WAIT ;;
    09) echo LAST-ACK ;; 0A) echo LISTEN ;; 0B) echo CLOSING ;; *) echo "$1" ;;
  esac
}

# 扫描 /proc/*/fd 建立 "socket inode -> 进程" 映射（无 ss/lsof 时的兜底）
declare -A INODE_PID
build_inode_map() {
  local p fd link ino
  for p in /proc/[0-9]*; do
    [ -d "$p/fd" ] || continue
    for fd in "$p"/fd/*; do
      link=$(readlink "$fd" 2>/dev/null) || continue
      case "$link" in socket:\[*\]) ino="${link#socket:[}"; ino="${ino%]}"; INODE_PID[$ino]="${p#/proc/}" ;; esac
    done
  done
}

proc_info() {
  local pid="$1" name cmd
  [ -r "/proc/$pid/comm" ] || { echo "-"; return; }
  name=$(tr -d '\n' < "/proc/$pid/comm" 2>/dev/null)
  cmd=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | cut -c1-90)
  if [ -n "$cmd" ]; then echo "$name（PID $pid）$cmd"; else echo "$name（PID $pid）"; fi
}

# 用 ss 采集（iproute2，几乎必有）；没有就退回 /proc
collect_with_ss() {
  local flag="$1" tag="$2"   # -t / -u
  ss -anpH "$flag" 2>/dev/null | awk -v tag="$tag" '
    {
      st=$1; local_addr=$4; peer=$5
      proc=""
      if (match($0, /users:\(\("[^"]+",pid=[0-9]+/)) {
        s=substr($0, RSTART, RLENGTH)
        gsub(/users:\(\("/, "", s); gsub(/",pid=/, " PID ", s); proc=s
      }
      print tag "\t" st "\t" local_addr "\t" peer "\t" proc
    }'
}

collect_with_proc() {
  local proto="$1" file v6=0 tag
  case "$proto" in
    tcp)  file=/proc/net/tcp ;;  tcp6) file=/proc/net/tcp6; v6=1 ;;
    udp)  file=/proc/net/udp ;;  udp6) file=/proc/net/udp6; v6=1 ;;
  esac
  tag=$(echo "${proto%6}" | tr 'a-z' 'A-Z')
  [ -r "$file" ] || return 0
  awk 'NR>1 {print $2"\t"$3"\t"$4"\t"$10}' "$file" | while IFS="$(printf '\t')" read -r la ra st ino; do
    local lh="${la%:*}" lp="${la#*:}" rh="${ra%:*}" rp="${ra#*:}"
    if [ "$v6" = "0" ]; then
      lip=$(hex2ip4 "$lh"); rip=$(hex2ip4 "$rh")
    else
      lip=$(hex2ip6 "$lh"); rip=$(hex2ip6 "$rh")
    fi
    pid="${INODE_PID[$ino]:-}"
    pstr="-"; [ -n "$pid" ] && pstr=$(proc_info "$pid")
    printf '%s\t%s\t%s:%d\t%s:%d\t%s\n' "$tag" "$(tcp_state "$st")" "$lip" "$((16#$lp))" "$rip" "$((16#$rp))" "$pstr"
  done
}

report() {
  echo "========== 主机信息 =========="
  echo "主机名　：$(hostname 2>/dev/null)"
  if [ -r /etc/os-release ]; then
    echo "发行版　：$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-未知}")"
  fi
  echo "内核　　：$(uname -srm)"
  echo "时间　　：$(date '+%Y-%m-%d %H:%M:%S %z')"
  if [ "$(id -u)" = "0" ]; then
    echo "当前身份：root · 可看到全部进程的连接归属"
  else
    echo "当前身份：$(id -un)（uid $(id -u)）· 非 root，只能看到本用户进程，建议 sudo 重跑"
  fi
  echo "网络接口："
  if command -v ip >/dev/null 2>&1; then
    ip -o -4 addr show 2>/dev/null | awk '{printf "  %-8s %s\n", $2, $4}'
    ip -o link show 2>/dev/null | awk -F'link/ether ' 'NF>1{split($1,n," "); split($2,m," "); if(length(m[1])==17) printf "  %-8s MAC %s\n", n[2], m[1]}' | sed 's/: *MAC/ MAC/' | head -20
  else
    echo "  （无 ip 命令，请安装 iproute2）"
  fi
  echo

  local rows listen conn
  if command -v ss >/dev/null 2>&1; then
    rows=$( { collect_with_ss -t TCP; collect_with_ss -u UDP; } )
    rows=$(printf '%s\n' "$rows" | awk -F'\t' '{
      n=split($3,a,":"); m=split($4,b,":")
      if (n<2 || m<2) next
      if (length(a[n])>5 || length(b[m])>5) next
      print }')
  else
    build_inode_map
    rows=$( { collect_with_proc tcp; collect_with_proc tcp6; collect_with_proc udp; collect_with_proc udp6; } )
  fi

  echo "========== 监听端口（本机在等别人连）=========="
  listen=$(printf '%s\n' "$rows" | awk -F'\t' '$2=="LISTEN" || $2=="UNCONN"')
  if [ -z "$listen" ]; then
    echo "（无）"
  else
    printf '%-4s %-8s %-24s %s\n' "协议" "状态" "本端地址" "进程"
    printf '%s\n' "$listen" | awk -F'\t' '{printf "%-4s %-8s %-24s %s\n", $1, $2, $3, ($5==""?"-":$5)}' | sort -u
  fi
  echo

  echo "========== 活动连接（已建立 / 半开 / 等待）=========="
  conn=$(printf '%s\n' "$rows" | awk -F'\t' '$2!="LISTEN" && $2!="UNCONN"')
  if [ -z "$conn" ]; then
    echo "（无）"
  else
    printf '%-11s %-24s %-24s %s\n' "状态" "本端" "对端" "进程"
    printf '%s\n' "$conn" | awk -F'\t' '{printf "%-11s %-24s %-24s %s\n", $2, $3, $4, ($5==""?"-":$5)}' | head -60
  fi
  echo

  echo "========== 对端聚合 TOP5 =========="
  printf '%s\n' "$conn" | awk -F'\t' '$4!="" && $4!="0.0.0.0:*" && $4!="[::]:*" && $4!="*:*" {print $4}' \
    | sort | uniq -c | sort -rn | head -5 | awk '{printf "  %-26s %s 条\n", $2, $1}'
  echo

  echo "========== 说明 =========="
  echo "· 本脚本只读本机数据，不向任何地址发包、不做扫描、不回连。"
  echo "· 非 root 只能看到当前用户的进程；root 才能看到全部连接背后的进程。"
  echo "· 跨主机无法拿到对端进程：本报告描述的是"本机这一侧"的真相。"
  echo "· 本工具仅供学习参考。"
}

if [ -n "$OUTFILE" ]; then
  if [ "$INTERVAL" -gt 0 ]; then
    while :; do
      { echo "########## $(date '+%F %T') ##########"; report; echo; } | tee -a "$OUTFILE"
      sleep "$INTERVAL"
    done
  else
    report | tee -a "$OUTFILE"
  fi
else
  if [ "$INTERVAL" -gt 0 ]; then
    while :; do
      { echo "########## $(date '+%F %T') ##########"; report; echo; }
      sleep "$INTERVAL"
    done
  else
    report
  fi
fi
