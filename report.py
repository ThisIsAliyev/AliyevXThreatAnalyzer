import os
from datetime import datetime
import config
import json
import csv
import io


def generate_full_report(ip_reports, global_stats, all_logs):
    """
    Generates the complete text report from all analysis data.
    This is used for the TXT export and the in-app styled viewer.
    """
    final_report_text = "=" * 60 + "\n"
    final_report_text += f"{config.PROJECT_NAME} - Threat Analysis Report\n"
    final_report_text += f"Version: {config.PROJECT_VERSION}\n"
    final_report_text += "=" * 60 + "\n"
    final_report_text += f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
    for ip_data in ip_reports:
        # We need the original logs for this IP to generate the raw log section
        ip_logs = [log for log in all_logs if log['source_ip'] == ip_data['ip']] if all_logs else []
        final_report_text += generate_ip_report_section(
            ip_data['ip'], ip_logs, ip_data['cti_results'], ip_data['stats'], ip_data.get('groq_analysis', {})
        )

    global_summary_report = generate_global_summary(global_stats)
    if config.USE_GROQ_AI and 'groq_global_analysis' in global_stats:
        global_summary_report += generate_groq_global_analysis_section(global_stats['groq_global_analysis'])

    final_report_text = (final_report_text + "\n" + global_summary_report) if ip_reports else (
                "No suspicious IPs found.\n\n" + global_summary_report)
    return final_report_text


def generate_ip_report_section(ip_address, ip_logs, cti_results, stats, groq_ip_analysis):
    """
    Generates a formatted report section for a single IP.
    """
    section = f"============================================================\n"
    section += f"### Analysis for IP: {ip_address} ###\n"
    section += f"============================================================\n\n"
    section += "--- Raw Logs ---\n"
    if ip_logs:
        for log in ip_logs[:10]:
            section += f"  - {log['timestamp']} | {log['http_method']} {log['uri']} | Status: {log['status_code']} | UA: {log['user_agent']}\n"
        if len(ip_logs) > 10:
            section += f"  ... and {len(ip_logs) - 10} more logs.\n"
    else:
        section += "  - (Raw logs not available in this context)\n"
    section += "\n"
    section += "--- CTI Results ---\n"
    for source, data in cti_results.items():
        section += f"  - {source}:\n"
        if 'error' in data:
            section += f"    - Error: {data['error']}\n"
        else:
            for key, value in data.items(): section += f"    - {key}: {value}\n"
    section += "\n"
    section += "--- Statistical Findings ---\n"
    for key, value in stats.items():
        section += f"  - {key}: {value}\n"
    section += "\n"
    if config.USE_GROQ_AI and groq_ip_analysis:
        section += "--- Groq AI Analyst Note ---\n"
        section += f"  - **Analyst Note**: {groq_ip_analysis.get('short_analyst_note', 'N/A')}\n"
        if behaviors := groq_ip_analysis.get('key_suspicious_behaviors', []):
            section += f"  - **Key suspicious behaviors**:\n"
            for b in behaviors: section += f"    - {b}\n"
        if scenarios := groq_ip_analysis.get('possible_attack_scenarios', []):
            section += f"  - **Possible attack scenarios**:\n"
            for s in scenarios: section += f"    - {s}\n"
        if actions := groq_ip_analysis.get('recommended_soc_actions', []):
            section += f"  - **Recommended SOC actions**:\n"
            for a in actions: section += f"    - {a}\n"
        section += "\n"
    return section


def generate_global_summary(global_stats):
    """
    Generates the global summary part of the report.
    """
    summary = f"\n{'#' * 60}\n"
    summary += f"### {config.PROJECT_NAME} - Global Summary ###\n"
    summary += f"{'#' * 60}\n\n"
    summary += f"- Total Requests Logged: {global_stats['Total Requests Logged']}\n"
    summary += f"- Number of Unique IPs: {len(global_stats['All Unique IPs'])}\n\n"
    summary += "--- Top 5 IPs by Request Volume ---\n"
    for ip, count in global_stats['Top 5 IPs by Request Volume']:
        summary += f"  - {ip}: {count} requests\n"
    summary += "\n"
    summary += "--- Top 10 Attacked URIs ---\n"
    for uri, count in global_stats.get('Top 10 URIs', []):
        summary += f"  - {uri}: {count} requests\n"
    summary += "\n"
    # Add HTTP Method Distribution to report (all methods, not just top 5)
    methods = global_stats.get('Method Distribution', {})
    if methods:
        summary += "--- HTTP Method Distribution ---\n"
        sorted_methods = sorted(methods.items(), key=lambda x: x[1], reverse=True)
        for method, count in sorted_methods:
            summary += f"  - {method}: {count} requests\n"
        summary += "\n"
    return summary


def generate_groq_global_analysis_section(groq_global_analysis):
    """
    Generates the section for global analysis from Groq AI.
    """
    section = "--- Groq AI Global Analysis ---\n"
    if groq_global_analysis:
        for key, value in groq_global_analysis.items():
            title = key.replace('_', ' ').replace('ips', 'IPs').title()
            section += f"  - **{title}**:\n"
            if isinstance(value, list) and value:
                for item in value: section += f"    - {item}\n"
            else:
                section += "    - N/A\n"
    else:
        section += "  - Global AI analysis was not available or conclusive.\n"
    section += "\n"
    return section


def generate_single_ip_report_text(ip_data):
    """Generates a text report for only one IP."""
    report_text = "=" * 60 + "\n"
    report_text += f"{config.PROJECT_NAME} - Individual IP Report\n"
    report_text += f"Version: {config.PROJECT_VERSION}\n"
    report_text += "=" * 60 + "\n"
    report_text += f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n\n"
    report_text += generate_ip_report_section(ip_data['ip'], [], ip_data['cti_results'], ip_data['stats'],
                                      ip_data.get('groq_analysis', {}))
    return report_text


def generate_ip_report_json(ip_data):
    """Generates a JSON report for a single IP."""
    report_data = {
        "report_metadata": {
            "tool": config.PROJECT_NAME,
            "generated_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "version": config.PROJECT_VERSION
        },
        "ip_analysis": ip_data
    }
    return json.dumps(report_data, indent=4)


def generate_full_report_json(analysis_data):
    """Generates a single JSON file for the entire analysis."""
    report_data = {
        "report_metadata": {
            "tool": config.PROJECT_NAME,
            "generated_at": datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            "version": config.PROJECT_VERSION
        },
        "analysis_data": analysis_data
    }
    return json.dumps(report_data, indent=4)


def generate_csv_report(ip_reports):
    """Generates a CSV summary of suspicious IPs, now including AI analysis."""
    if not ip_reports:
        return "No suspicious IPs found."

    output = io.StringIO()
    writer = csv.writer(output)

    headers = [
        "IP Address", "Risk Score", "Risk Level", "Country",
        "Abuse Confidence Score", "Total Abuse Reports",
        "VirusTotal Malicious Vendors", "Attack Patterns",
        "Suspicious User-Agents", "AI Analyst Note", "AI Recommended Actions"
    ]
    writer.writerow(headers)

    for ip_data in ip_reports:
        cti = ip_data.get('cti_results', {})
        abuse_db = cti.get('AbuseIPDB', {})
        vt = cti.get('VirusTotal', {})
        stats_data = ip_data.get('stats', {})
        ai_data = ip_data.get('groq_analysis', {})

        row = [
            ip_data.get('ip', 'N/A'),
            ip_data.get('risk_score', 0),
            ip_data.get('risk_level', 'N/A'),
            abuse_db.get('Country', 'N/A'),
            abuse_db.get('Abuse Confidence Score', 'N/A'),
            abuse_db.get('Total Reports', 'N/A'),
            vt.get('Analysis Stats', '0'),
            ', '.join(ip_data.get('attack_patterns', [])),
            stats_data.get('Suspicious User-Agents', 'None'),
            ai_data.get('short_analyst_note', 'N/A'),
            '; '.join(ai_data.get('recommended_soc_actions', []))
        ]
        writer.writerow(row)

    return output.getvalue()


def save_report(report_content):
    """
    Saves the report to the reports directory with timestamp and project name.
    """
    os.makedirs('reports', exist_ok=True)
    timestamp = datetime.now().strftime('%Y%m%d_%H%M%S')
    filename = f'reports/{config.PROJECT_NAME}_report_{timestamp}.txt'
    
    with open(filename, 'w', encoding='utf-8') as f:
        f.write(report_content)
    
    print(f"\n[+] Report saved: {filename}")
    return filename

