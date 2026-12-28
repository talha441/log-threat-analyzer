#!/usr/bin/env python3
import argparse,collections,json,re,sys
PATTERNS={"sql_injection":r"(union\s+select|or\s+1=1|information_schema)","xss":r"(<script|onerror=|javascript:)","path_traversal":r"(\.\./|%2e%2e)","scanner":r"(sqlmap|nikto|nmap|masscan|zgrab)","sensitive_file":r"(\.env|\.git|wp-config|phpinfo)","command_injection":r"(;\s*(cat|ls|id|whoami)|\|\s*(sh|bash))"}
def analyze(lines):
    hits=[];ips=collections.Counter()
    for i,line in enumerate(lines,1):
        m=re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b",line)
        if m:ips[m.group(1)]+=1
        low=line.lower()
        for name,pat in PATTERNS.items():
            if re.search(pat,low):hits.append({"line":i,"type":name,"text":line.strip()[:240]})
    return {"lines":len(lines),"suspicious":len(hits),"top_ips":ips.most_common(10),"hits":hits[:200]}
def main():
    a=argparse.ArgumentParser();a.add_argument("logfile");x=a.parse_args();lines=open(x.logfile,encoding="utf-8",errors="ignore").readlines();print(json.dumps(analyze(lines),indent=2));return 0
if __name__=="__main__":sys.exit(main())
