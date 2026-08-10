import os
import sys

def scan_file(file_path):
    vulnerabilities = []
    if not os.path.isfile(file_path):
        return vulnerabilities
    try:
        with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read()
            if 'eval(' in content or 'os.system(' in content:
                vulnerabilities.append(f"Potential Code Injection in {file_path}")
    except Exception:
        pass
    return vulnerabilities

def main():
    target = sys.argv[1] if len(sys.argv) > 1 else '.'
    all_vulns = []

    if os.path.isdir(target):
        for root, _, files in os.walk(target):
            for file in files:
                if file.endswith(('.py', '.cpp', '.c', '.h', '.js')):
                    path = os.path.join(root, file)
                    all_vulns.extend(scan_file(path))
    else:
        all_vulns.extend(scan_file(target))

    print(f"Scan complete. Found {len(all_vulns)} issue(s).")
    for v in all_vulns:
        print(f"- {v}")

if __name__ == '__main__':
    main()
