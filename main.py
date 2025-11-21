# main.py
import sys
import parser
import cti
import stats
import report
import config
import ai_integration


def main():
    if len(sys.argv) != 2:
        print("Usage: python3 main.py <log_file_path>")
        sys.exit(1)

    log_file_path = sys.argv[1]

    try:
        with open(log_file_path, 'r') as f:
            log_lines = f.readlines()
    except FileNotFoundError:
        print(f"Error: The file '{log_file_path}' was not found.")
        sys.exit(1)

    print(f"\n{'='*60}")
    print(f"{config.PROJECT_NAME} v{config.PROJECT_VERSION} - Log Analysis Starting")
    print(f"{'='*60}\n")
    print(f"[+] Parsing {len(log_lines)} log entries...")
    all_logs = [parser.parse_log_entry(line) for line in log_lines]
    all_logs = [log for log in all_logs if log is not None]  # Filter out parsing errors

    unique_ips = sorted(list(set(log['source_ip'] for log in all_logs)))
    print(f"[+] Found {len(unique_ips)} unique IP addresses.")

    per_ip_reports = ""
    suspicious_ip_count = 0

    for ip in unique_ips:
        print(f"\n[+] Analyzing IP: {ip}")
        ip_logs = [log for log in all_logs if log['source_ip'] == ip]

        # CTI checks
        abuseipdb_info = cti.get_abuseipdb_info(ip)
        vt_info = cti.get_virustotal_info(ip)

        cti_data = {
            "AbuseIPDB": abuseipdb_info,
            "VirusTotal": vt_info,
        }

        # Calculate statistics
        ip_stats = stats.calculate_ip_statistics(ip_logs)

        # Basic criteria to decide if an IP is suspicious enough for a detailed report
        is_suspicious = (
                (isinstance(abuseipdb_info.get('Abuse Confidence Score'), int) and abuseipdb_info.get(
                    'Abuse Confidence Score') > 25) or
                ("flagged as malicious" in vt_info.get('Analysis Stats', '')) or
                (ip_stats and ip_stats.get('Suspicious User-Agents') != 'None') or
                (ip_stats and ip_stats.get('4xx Client Errors', 0) > 20)
        )

        groq_ip_analysis = {}
        if is_suspicious:
            suspicious_ip_count += 1
            print(f"  [!] Suspicious activity detected. Adding to report.")

            if config.USE_GROQ_AI:
                print(f"  [.] Requesting Groq AI analysis for {ip}...")
                sample_logs_for_groq = ip_logs[:10]  # Send first 10 logs to Groq
                groq_ip_analysis = ai_integration.get_groq_analysis(ip, cti_data, ip_stats, sample_logs_for_groq)
            else:
                groq_ip_analysis = {
                    "Key suspicious behaviors": ["AI analysis is disabled."],
                    "Possible attack scenarios": ["AI analysis is disabled."],
                    "Recommended SOC actions": ["AI analysis is disabled."],
                    "Short Analyst Note": "AI analysis is disabled. Manual review recommended."
                }

            per_ip_reports += report.generate_ip_report_section(ip, ip_logs, cti_data, ip_stats, groq_ip_analysis)

    # Generate Global Summary
    global_statistics = stats.calculate_global_statistics(all_logs, unique_ips)
    global_summary_report = report.generate_global_summary(global_statistics)

    groq_global_analysis = {}
    if config.USE_GROQ_AI:
        print("\n[.] Requesting Groq AI global analysis...")
        groq_global_analysis = ai_integration.get_groq_global_analysis(global_statistics, all_logs, unique_ips)
        global_summary_report += report.generate_groq_global_analysis_section(groq_global_analysis)

    # Combine and save the final report
    if suspicious_ip_count > 0 or config.USE_GROQ_AI:
        final_report = per_ip_reports + "\n" + global_summary_report
        report.save_report(final_report)
    else:
        print("\n[+] No suspicious IPs found that meet the reporting criteria, and AI analysis is disabled.")


if __name__ == "__main__":
    main()