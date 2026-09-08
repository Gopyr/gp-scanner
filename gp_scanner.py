#!/usr/bin/env python3
"""
GP-Scanner — YAML-template Vulnerability Scanner (Nuclei-style).
By Gopyr
"""
import argparse, json, sys, os, glob
import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
import requests

LOGO = """
  _______  _______       _______  _______  _______  __    _  __    _  _______  ______      
 |       ||       |     |       ||       ||   _   ||  |  | ||  |  | ||       ||    _ |     
 |   _   ||.  _   |     |  _____||       ||  |_|  ||   |_| ||   |_| ||    ___||   | ||     
 |  | |  ||.  |   |     | |_____ |       ||       ||       ||       ||   |___ |   |_||_    
 |  |_|  ||.  |   |     |_____  ||      _||       ||  _    ||  _    ||    ___||    __  |   
 |       ||.  |   |      _____| ||     |_ |   _   || | |   || | |   ||   |___ |   |  | |   
 |_______||___|   |     |_______||_______||__| |__||_|  |__||_|  |__||_______||___|  |_|   
              |___|                                                                       
By Gopyr
"""

def parse_yaml_simple(path):
    # Lightweight YAML parser for simple matcher templates without external PyYAML dependency
    template = {"id": "unknown", "info": {}, "requests": []}
    try:
        with open(path, 'r') as f:
            lines = f.readlines()
        
        req = {}
        matchers = []
        in_requests = False
        in_matchers = False

        for line in lines:
            stripped = line.strip()
            if not stripped or stripped.startswith('#'):
                continue
            if stripped.startswith('id:'):
                template['id'] = stripped.split(':', 1)[1].strip()
            elif stripped.startswith('name:'):
                template['info']['name'] = stripped.split(':', 1)[1].strip()
            elif stripped.startswith('severity:'):
                template['info']['severity'] = stripped.split(':', 1)[1].strip()
            elif stripped.startswith('requests:'):
                in_requests = True
            elif in_requests and stripped.startswith('- method:'):
                if req:
                    if matchers: req['matchers'] = matchers; matchers = []
                    template['requests'].append(req)
                    req = {}
                req['method'] = stripped.split(':', 1)[1].strip().upper()
            elif in_requests and stripped.startswith('path:'):
                req['path'] = stripped.split(':', 1)[1].strip()
            elif stripped.startswith('matchers:'):
                in_matchers = True
            elif in_matchers and stripped.startswith('- type:'):
                if matchers and 'type' in matchers[-1]:
                    pass
                matchers.append({'type': stripped.split(':', 1)[1].strip()})
            elif in_matchers and stripped.startswith('value:'):
                val_raw = stripped.split(':', 1)[1].strip()
                if val_raw.startswith('[') and val_raw.endswith(']'):
                    vals = [v.strip().strip("'\"") for v in val_raw[1:-1].split(',')]
                    matchers[-1]['value'] = vals
                else:
                    matchers[-1]['value'] = [val_raw.strip("'\"")]

        if req:
            if matchers: req['matchers'] = matchers
            template['requests'].append(req)
    except Exception as e:
        print(f"[-] Error parsing {path}: {e}")
    return template

def run_scan(target_url, templates_dir):
    pattern = os.path.join(templates_dir, "*.yaml")
    template_files = glob.glob(pattern)

    if not template_files:
        print(f"[-] Tidak ditemukan file template YAML di {templates_dir}")
        return None

    print(f"\n[+] Memuat {len(template_files)} template pemindaian dari {templates_dir}...")
    templates = [parse_yaml_simple(tf) for tf in template_files]

    print(f"[+] Memulai pemindaian target: {target_url}\n")
    report = {
        "target": target_url,
        "total_templates": len(templates),
        "matches": []
    }

    for t in templates:
        t_id = t.get('id', 'unknown')
        t_name = t.get('info', {}).get('name', t_id)
        severity = t.get('info', {}).get('severity', 'info')

        for req in t.get('requests', []):
            method = req.get('method', 'GET')
            path = req.get('path', '/')
            full_url = target_url.rstrip('/') + '/' + path.lstrip('/')

            try:
                res = requests.request(method, full_url, timeout=5, verify=False, allow_redirects=False)
                # Check matchers
                matched = True
                for m in req.get('matchers', []):
                    m_type = m.get('type')
                    m_vals = m.get('value', [])

                    if m_type == 'status':
                        if res.status_code not in [int(v) for v in m_vals]:
                            matched = False
                    elif m_type == 'word':
                        found_any = any(v.lower() in res.text.lower() for v in m_vals)
                        if not found_any:
                            matched = False

                if matched:
                    print(f"  [\033[91mMATCH\033[0m] [{t_id}] {t_name} exposed at {full_url} [{res.status_code} OK]")
                    report["matches"].append({
                        "template_id": t_id,
                        "name": t_name,
                        "severity": severity,
                        "url": full_url,
                        "status": res.status_code
                    })
                else:
                    print(f"  [SAFE]  [{t_id}] {full_url} [{res.status_code}]")
            except Exception as e:
                print(f"  [ERROR] [{t_id}] {full_url}: {e}")

    print(f"\n[+] Pemindaian selesai. Ditemukan {len(report['matches'])} kerentanan/match.")
    return report

def interactive_menu():
    os.system('cls' if os.name == 'nt' else 'clear')
    print(LOGO)
    print("GP-Scanner Interactive Mode\n")
    url = input("Masukkan URL Target (e.g. http://localhost:3000): ").strip()
    if not url:
        print("URL tidak boleh kosong.")
        sys.exit(1)
    
    t_dir = input("Path direktori templates (default: ./templates): ").strip() or "./templates"
    out = input("Simpan output JSON (default: scan_report.json): ").strip() or "scan_report.json"

    report = run_scan(url, t_dir)
    if report:
        with open(out, 'w') as f:
            json.dump(report, f, indent=2)
        print(f"[+] Laporan disimpan ke {out}")

def main():
    if len(sys.argv) == 1:
        interactive_menu()
        return

    parser = argparse.ArgumentParser(description="GP-Scanner — YAML Template Vulnerability Scanner By Gopyr")
    parser.add_argument("url", nargs="?", help="Target URL")
    parser.add_argument("--templates", help="Templates directory", default="./templates")
    parser.add_argument("--output", help="Output JSON report file", default="scan_report.json")
    args = parser.parse_args()

    if not args.url:
        interactive_menu()
        return

    report = run_scan(args.url, args.templates)
    if report and args.output:
        with open(args.output, "w") as f:
            json.dump(report, f, indent=2)
        print(f"\n[+] Laporan disimpan ke {args.output}")

if __name__ == "__main__":
    main()
