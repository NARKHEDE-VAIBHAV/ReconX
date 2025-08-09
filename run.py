#!/usr/bin/env python3

import socket
import requests
import concurrent.futures
import dns.resolver
import json
import sys
import time
from urllib.parse import urlparse

TIMEOUT = 2.0
THREADS = 200
COMMON_PORTS = [
    21,22,23,25,53,80,110,111,135,139,143,161,179,194,443,445,465,587,636,989,990,
    993,995,1080,1194,1433,1521,1723,2049,2082,2083,2086,2087,2095,2096,2181,2375,
    3306,3389,3690,4444,5000,5432,5900,5901,6000,6379,6667,8000,8008,8080,8081,8443,8888,9000,9100,9200,27017
]

DEFAULT_WORDLIST = [
    "www","mail","ftp","webmail","smtp","api","dev","staging","test","beta",
    "admin","adminpanel","portal","blog","shop","store","cpanel","autodiscover",
    "m","remote","secure","server","dashboard"
]
GEO_API = "http://ip-api.com/json/"      
VPNAPI_URL = "https://vpnapi.io/api/"      
VPNAPI_KEY = "demo"
IPINFO_URL = "https://ipinfo.io/"   


def ok(msg="OK"):
    print(msg)
def err(msg):
    print("[!]", msg, file=sys.stderr)

def resolve_host(host):
    """Resolve hostname to IP (returns first A record or None)."""
    try:
        return socket.gethostbyname(host)
    except Exception:
        return None


def _scan_port_one(target_ip, port, timeout=TIMEOUT):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        code = s.connect_ex((target_ip, port))
        if code == 0:
 
            banner = ""
            try:
                s.sendall(b"\r\n")
                s.settimeout(1.0)
                banner = s.recv(1024).decode(errors="ignore").strip()
            except Exception:
                banner = ""
            try:
                service = socket.getservbyport(port)
            except Exception:
                service = "unknown"
            return (port, service, banner)
    except Exception:
        pass
    finally:
        try:
            s.close()
        except:
            pass
    return None

def port_scanner(target, ports=None, threads=50):
    """Scan target (domain or IP). ports: iterable of ports or None -> COMMON_PORTS."""
    print("\n[🔍] Port scan starting for", target)
    target_ip = resolve_host(target) if not is_ip(target) else target
    if not target_ip:
        err("Cannot resolve target.")
        return []
    if ports is None:
        ports = COMMON_PORTS
    results = []
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = {ex.submit(_scan_port_one, target_ip, p): p for p in ports}
        for fut in concurrent.futures.as_completed(futures):
            try:
                r = fut.result()
                if r:
                    results.append(r)
                    port, service, banner = r
                    print(f"[OPEN] {port:5d}  service={service:12s}  banner='{banner[:120]}'")
            except Exception as e:
                continue
    elapsed = time.time() - start
    print(f"[✔] Port scan complete — {len(results)} open ports found. Time: {elapsed:.2f}s")
    return sorted(results, key=lambda x: x[0])


def _check_subdomain(domain, label, timeout=TIMEOUT):
    sub = f"{label}.{domain}"
    try:
        answers = dns.resolver.resolve(sub, "A", lifetime=timeout)
        ips = [str(r) for r in answers]
    except Exception:
        return None

    server = "unknown"
    url = f"http://{sub}"
    try:
        r = requests.get(url, timeout=2, allow_redirects=True)
        server = r.headers.get("Server", "unknown")
    except Exception:
        try:
            r = requests.get(f"https://{sub}", timeout=2, verify=False)
            server = r.headers.get("Server", "unknown")
        except Exception:
            server = "unknown"
    return {"subdomain": sub, "ips": ips, "server": server}

def subdomain_finder(domain, wordlist=None, threads=50):
    """Find subdomains using provided wordlist."""
    print("\n[🌐] Subdomain brute-forcing for:", domain)
    if wordlist is None:
        wordlist = DEFAULT_WORDLIST
    found = []
    start = time.time()
    with concurrent.futures.ThreadPoolExecutor(max_workers=threads) as ex:
        futures = [ex.submit(_check_subdomain, domain, w) for w in wordlist]
        for fut in concurrent.futures.as_completed(futures):
            try:
                r = fut.result()
                if r:
                    found.append(r)
                    print(f"[FOUND] {r['subdomain']} -> {','.join(r['ips'])}  Server: {r['server']}")
            except Exception:
                pass
    elapsed = time.time() - start
    print(f"[✔] Subdomain scan complete — {len(found)} found. Time: {elapsed:.2f}s")
    return found

def ip_geolocation(ip):
    print("\n[📍] IP Geolocation for:", ip)
    try:
        res = requests.get(GEO_API + ip, timeout=6).json()
    except Exception as e:
        err("Geo API request failed: " + str(e)); return None
    if res.get("status") != "success":
        err("Geo lookup failed: " + json.dumps(res))
        return res
    out = {
        "ip": res.get("query"),
        "country": res.get("country"),
        "region": res.get("regionName"),
        "city": res.get("city"),
        "lat": res.get("lat"),
        "lon": res.get("lon"),
        "isp": res.get("isp"),
        "org": res.get("org"),
        "as": res.get("as"),
        "timezone": res.get("timezone"),
        "zip": res.get("zip")
    }
    for k,v in out.items():
        print(f"{k:10s}: {v}")
    return out

def vpn_proxy_check(ip):
    print("\n[🛡] VPN/Proxy/Tor check for:", ip)
    info = {}
    try:
        r = requests.get(f"{IPINFO_URL}{ip}/json", timeout=6).json()
        info['ipinfo'] = r
    except Exception as e:
        info['ipinfo_error'] = str(e)
    try:
        r2 = requests.get(f"{VPNAPI_URL}{ip}?key={VPNAPI_KEY}", timeout=6).json()
        info['vpnapi'] = r2
    except Exception as e:
        info['vpnapi_error'] = str(e)
    ipinfo = info.get('ipinfo', {})
    vpnapi = info.get('vpnapi', {})
    if ipinfo:
        print("ipinfo summary:")
        for k in ("ip","hostname","city","region","country","org","loc"):
            if k in ipinfo:
                print(f"  {k:9s}: {ipinfo.get(k)}")
    if vpnapi and isinstance(vpnapi, dict):
        security = vpnapi.get("security") or {}
        print("vpnapi security flags:")
        for k in ("vpn","proxy","tor","relay","hosting"):
            if k in security:
                print(f"  {k:7s}: {security.get(k)}")
    return info

def do_everything(target_domain_or_ip, ports=None, wordlist=None, threads=THREADS):

    target = target_domain_or_ip.strip()
    ip = resolve_host(target) if not is_ip(target) else target
    if not ip:
        err("Cannot resolve target.")
        return
    print(f"\n=== Running ALL checks for {target} ({ip}) ===")
    geo = ip_geolocation(ip)
    vpn_info = vpn_proxy_check(ip)
    subs = []
    if not is_ip(target):
        subs = subdomain_finder(target, wordlist=wordlist or DEFAULT_WORDLIST, threads=min(threads,50))
    ports_to_scan = ports if ports else COMMON_PORTS
    port_results = port_scanner(ip, ports=ports_to_scan, threads=min(threads,500))
    return {"geo":geo, "vpn":vpn_info, "subdomains":subs, "ports":port_results}

def is_ip(s):
    try:
        socket.inet_aton(s)
        return True
    except Exception:
        return False

def ask_user_do_all():
    print("\nEnter the target (domain or IP). For domain scanning (subdomains) enter a domain, e.g., codewithharry.com")
    t = input("Target: ").strip()
    if not t:
        print("No target provided. Exiting.")
        return
    scan_all_ports = ""
    use_wordlist = ""
    try:
        do = input("Run everything (geo+vpn+subdomains+ports)? [Y/n] ").strip().lower() or "y"
        if do not in ("","y","yes"):
            print("Cancelled.")
            return
    except Exception:
        pass

    print("\nPort scan options:")
    print("  1) Quick (common ports)")
    print("  2) Top 1000 (recommended, slower)")
    print("  3) Full 1-65535 (very slow)")
    choice = input("Choose (1/2/3) [1]: ").strip() or "1"
    if choice == "2":

        ports = top_1000_ports()
    elif choice == "3":
        ports = list(range(1,65536))
    else:
        ports = COMMON_PORTS

    w = input("Use built-in subdomain wordlist (y) or provide comma-separated labels (c)? [y/c]: ").strip().lower() or "y"
    if w.startswith("c"):
        custom = input("Enter comma-separated labels (e.g., www,dev,api): ").strip()
        wordlist = [x.strip() for x in custom.split(",") if x.strip()]
    else:
        wordlist = DEFAULT_WORDLIST

    try:
        thr = int(input(f"Threads (recommended {THREADS}): ").strip() or THREADS)
    except Exception:
        thr = THREADS

    res = do_everything(t, ports=ports, wordlist=wordlist, threads=thr)
    print("\n=== ALL TASKS COMPLETED ===")
    save = input("Save results to file? [y/N]: ").strip().lower() or "n"
    if save.startswith("y"):
        fname = f"scan_{t.replace('/','_')}_{int(time.time())}.json"
        try:
            with open(fname, "w", encoding="utf-8") as f:
                json.dump(res, f, indent=2)
            print("Saved to", fname)
        except Exception as e:
            err("Failed to save: " + str(e))
    print("Done.")

def top_1000_ports():
    base = COMMON_PORTS.copy()
    extra = list(range(1000,1100)) + list(range(2000,2030)) + list(range(3000,3050)) + [3306,3389,5000,8080,8443]
    combined = sorted(set(base + extra))
    return combined

def main_menu():
    while True:
        print("\n=== Cybersecurity Toolkit ===")
        print("1. Port Scanner")
        print("2. Subdomain Finder")
        print("3. IP Geo-location")
        print("4. VPN/Proxy/Tor Checker")
        print("5. Do EVERYTHING for a target (geo+vpn+subdomains+ports)")
        print("6. Exit")
        choice = input("Select an option: ").strip()
        if choice == "1":
            t = input("Target (IP or domain): ").strip()
            p_choice = input("Use quick/common ports or enter comma list or 'top1000'? [common/top1000/list]: ").strip().lower() or "common"
            if p_choice == "top1000":
                ports = top_1000_ports()
            elif p_choice == "list":
                s = input("Enter ports comma-separated (e.g., 22,80,443): ").strip()
                try:
                    ports = [int(x.strip()) for x in s.split(",") if x.strip()]
                except:
                    ports = COMMON_PORTS
            else:
                ports = COMMON_PORTS
            thr = int(input(f"Threads [{THREADS}]: ").strip() or THREADS)
            port_scanner(t, ports=ports, threads=thr)
        elif choice == "2":
            domain = input("Domain (example.com): ").strip()
            wl_choice = input("Use built-in wordlist? [Y/n]: ").strip().lower() or "y"
            if wl_choice.startswith("n"):
                s = input("Enter comma-separated subdomain labels: ").strip()
                wl = [x.strip() for x in s.split(",") if x.strip()]
            else:
                wl = DEFAULT_WORDLIST
            thr = int(input(f"Threads [{min(THREADS,100)}]: ").strip() or min(THREADS,100))
            subdomain_finder(domain, wordlist=wl, threads=thr)
        elif choice == "3":
            ip = input("IP address: ").strip()
            ip_geolocation(ip)
        elif choice == "4":
            ip = input("IP address: ").strip()
            vpn_proxy_check(ip)
        elif choice == "5":
            ask_user_do_all()
        elif choice == "6":
            print("Bye.")
            break
        else:
            print("Invalid choice.")

if __name__ == "__main__":
    try:
        main_menu()
    except KeyboardInterrupt:
        print("\nInterrupted. Exiting.")
        sys.exit(0)
