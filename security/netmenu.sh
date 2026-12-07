#!/usr/bin/env bash
#
# netmenu.sh - Menu Quan sat & Phong thu mang (chi phuc vu lab/he thong duoc phep)
# Yeu cau: chay bang sudo/root de cai dat goi va chinh firewall.

set -euo pipefail

# ---------- Mau sac (cho de nhin) ----------
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
CYAN='\033[0;36m'
NC='\033[0m'

need_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[!] Script nay can quyen root. Hay chay: sudo $0${NC}"
        exit 1
    fi
}

pause() {
    read -rp "Nhan Enter de quay lai menu..." _
}

install_pkg() {
    local pkg="$1"
    if ! dpkg -s "$pkg" &>/dev/null; then
        echo -e "${YELLOW}[*] Dang cai dat ${pkg} ...${NC}"
        apt update -y && apt install -y "$pkg"
    else
        echo -e "${GREEN}[*] ${pkg} da duoc cai dat.${NC}"
    fi
}

# ==================================================
# PHAN 1: QUAN SAT (wireshark / tcpdump)
# ==================================================
observe_menu() {
    while true; do
        clear
        echo -e "${CYAN}=== MENU QUAN SAT GOI TIN ===${NC}"
        echo "1) Cai dat & mo Wireshark (GUI)"
        echo "2) Cai dat & bat goi tin bang tcpdump (CLI)"
        echo "3) Xem danh sach interface mang"
        echo "0) Quay lai menu chinh"
        read -rp "Chon: " choice
        case "$choice" in
            1)
                install_pkg wireshark
                echo -e "${YELLOW}[*] Mo Wireshark... (can moi truong do hoa, neu la server khong GUI se loi)${NC}"
                wireshark & disown || echo -e "${RED}[!] Khong the mo GUI. Hay dung tshark/tcpdump thay the.${NC}"
                pause
                ;;
            2)
                install_pkg tcpdump
                ip -brief link show 2>/dev/null || ifconfig -a
                read -rp "Nhap ten interface muon bat (vd: eth0): " iface
                read -rp "So luong goi tin muon bat (Enter = khong gioi han, Ctrl+C de dung): " count
                if [[ -z "$count" ]]; then
                    tcpdump -i "$iface" -nn
                else
                    tcpdump -i "$iface" -nn -c "$count"
                fi
                pause
                ;;
            3)
                ip -brief link show 2>/dev/null || ifconfig -a
                pause
                ;;
            0) break ;;
            *) echo -e "${RED}Lua chon khong hop le${NC}"; sleep 1 ;;
        esac
    done
}

# ==================================================
# PHAN 2: PHONG THU (ufw hoac iptables)
# ==================================================

choose_firewall() {
    echo -e "${CYAN}Chon cong cu firewall:${NC}"
    echo "1) ufw"
    echo "2) iptables"
    read -rp "Chon (1/2): " fw_choice
    case "$fw_choice" in
        1) FW_TOOL="ufw" ;;
        2) FW_TOOL="iptables" ;;
        *) echo -e "${RED}Lua chon khong hop le${NC}"; return 1 ;;
    esac

    install_pkg "$FW_TOOL"

    if [[ "$FW_TOOL" == "ufw" ]]; then
        systemctl enable ufw --now 2>/dev/null || true
        ufw --force enable
        echo -e "${GREEN}[*] ufw da duoc enable qua systemctl/ufw enable.${NC}"
    else
        # iptables khong co service bat buoc tren moi distro,
        # nhung ta dam bao iptables-persistent de luu rule (tuy chon)
        install_pkg iptables-persistent
        systemctl enable netfilter-persistent --now 2>/dev/null || true
        echo -e "${GREEN}[*] iptables + netfilter-persistent da duoc enable.${NC}"
    fi
}

defense_actions_menu() {
    while true; do
        clear
        echo -e "${CYAN}=== MENU HANH DONG PHONG THU (${FW_TOOL}) ===${NC}"
        echo "1) Drop tat ca packet tu ngoai vao"
        echo "2) Reject tat ca packet tu ngoai vao"
        echo "3) Filter (chan) tat ca cac cong"
        echo "4) Filter (chan) mot so cong nhat dinh"
        echo "5) Chan mot IP cu the"
        echo "6) Allow (cho phep) mot IP cu the"
        echo "7) Xem trang thai / rule hien tai"
        echo "0) Quay lai menu chinh"
        read -rp "Chon: " act

        case "$act" in
            1)
                if [[ "$FW_TOOL" == "ufw" ]]; then
                    ufw default deny incoming
                    echo -e "${GREEN}[*] Da set default DENY (drop) cho incoming.${NC}"
                else
                    iptables -P INPUT DROP
                    echo -e "${GREEN}[*] Da set policy INPUT = DROP.${NC}"
                fi
                pause ;;
            2)
                if [[ "$FW_TOOL" == "ufw" ]]; then
                    ufw default reject incoming
                    echo -e "${GREEN}[*] Da set default REJECT cho incoming.${NC}"
                else
                    iptables -P INPUT DROP
                    iptables -A INPUT -j REJECT --reject-with icmp-port-unreachable
                    echo -e "${GREEN}[*] Da them rule REJECT cho tat ca incoming (iptables).${NC}"
                fi
                pause ;;
            3)
                if [[ "$FW_TOOL" == "ufw" ]]; then
                    ufw deny from any to any
                    echo -e "${GREEN}[*] Da chan toan bo cac cong (ufw deny all).${NC}"
                else
                    iptables -A INPUT -j DROP
                    echo -e "${GREEN}[*] Da them rule DROP tat ca cong (iptables).${NC}"
                fi
                pause ;;
            4)
                read -rp "Nhap cac cong can chan, cach nhau boi dau phay (vd: 22,80,443): " ports
                IFS=',' read -ra PORT_ARR <<< "$ports"
                for p in "${PORT_ARR[@]}"; do
                    p_trim=$(echo "$p" | xargs)
                    if [[ "$FW_TOOL" == "ufw" ]]; then
                        ufw deny "$p_trim"
                        echo -e "${GREEN}[*] Da chan cong ${p_trim} (ufw).${NC}"
                    else
                        iptables -A INPUT -p tcp --dport "$p_trim" -j DROP
                        iptables -A INPUT -p udp --dport "$p_trim" -j DROP
                        echo -e "${GREEN}[*] Da chan cong ${p_trim} (iptables, tcp+udp).${NC}"
                    fi
                done
                pause ;;
            5)
                read -rp "Nhap IP can chan: " block_ip
                if [[ "$FW_TOOL" == "ufw" ]]; then
                    ufw deny from "$block_ip"
                    echo -e "${GREEN}[*] Da chan IP ${block_ip} (ufw).${NC}"
                else
                    iptables -A INPUT -s "$block_ip" -j DROP
                    echo -e "${GREEN}[*] Da chan IP ${block_ip} (iptables).${NC}"
                fi
                pause ;;
            6)
                read -rp "Nhap IP can allow: " allow_ip
                if [[ "$FW_TOOL" == "ufw" ]]; then
                    ufw allow from "$allow_ip"
                    echo -e "${GREEN}[*] Da allow IP ${allow_ip} (ufw).${NC}"
                else
                    iptables -I INPUT -s "$allow_ip" -j ACCEPT
                    echo -e "${GREEN}[*] Da allow IP ${allow_ip} (iptables, chen len dau chain).${NC}"
                fi
                pause ;;
            7)
                if [[ "$FW_TOOL" == "ufw" ]]; then
                    ufw status verbose
                else
                    iptables -L -n -v --line-numbers
                fi
                pause ;;
            0) break ;;
            *) echo -e "${RED}Lua chon khong hop le${NC}"; sleep 1 ;;
        esac
    done
}

defense_menu() {
    need_root
    choose_firewall || return
    defense_actions_menu
}

# ==================================================
# MENU CHINH
# ==================================================
main_menu() {
    while true; do
        clear
        echo -e "${CYAN}=========================================${NC}"
        echo -e "${CYAN}   MENU QUAN SAT & PHONG THU MANG${NC}"
        echo -e "${CYAN}=========================================${NC}"
        echo "1) Phong thu (ufw/iptables: drop/reject/filter/chan-allow IP)"
        echo "2) Quan sat (wireshark/tcpdump)"
        echo "0) Thoat"
        read -rp "Chon: " opt
        case "$opt" in
            1) defense_menu ;;
            2) observe_menu ;;
            0) echo "Tam biet."; exit 0 ;;
            *) echo -e "${RED}Lua chon khong hop le${NC}"; sleep 1 ;;
        esac
    done
}

main_menu
