from collections import Counter
from datetime import datetime
import pycountry_convert as pc

SUSPICIOUS_AGENTS = ['sqlmap', 'nikto', 'dirbuster', 'nmap', 'masscan', 'zgrab', 'hydra', 'gobuster']


def calculate_ip_statistics(ip_logs):
    """
    Calculates statistics for a given list of log entries for a single IP.
    """
    if not ip_logs:
        return None

    total_requests = len(ip_logs)
    client_errors = sum(1 for log in ip_logs if 400 <= log['status_code'] < 500)
    server_errors = sum(1 for log in ip_logs if 500 <= log['status_code'] < 600)
    http_methods = set(log['http_method'] for log in ip_logs)

    detected_user_agents = set()
    for log in ip_logs:
        for agent in SUSPICIOUS_AGENTS:
            if agent.lower() in log['user_agent'].lower():
                detected_user_agents.add(agent)

    return {
        'Total Requests': total_requests,
        '4xx Client Errors': client_errors,
        '5xx Server Errors': server_errors,
        'Unique HTTP Methods': len(http_methods),
        'Suspicious User-Agents': ', '.join(detected_user_agents) if detected_user_agents else 'None'
    }


def calculate_global_statistics(all_logs, unique_ips, ip_reports_data):
    """
    Calculates comprehensive global statistics from all parsed logs for the dashboard.
    """
    total_200 = sum(1 for log in all_logs if log['status_code'] == 200)
    total_4xx = sum(1 for log in all_logs if 400 <= log['status_code'] < 500)
    total_5xx = sum(1 for log in all_logs if 500 <= log['status_code'] < 600)

    # Status Code Distribution for pie chart
    status_distribution = {
        'Success (2xx)': total_200,
        'Client Error (4xx)': total_4xx,
        'Server Error (5xx)': total_5xx
    }
    # Filter out zero-count statuses
    status_distribution = {k: v for k, v in status_distribution.items() if v > 0}

    # Top attacking countries
    country_counts = Counter()
    for report in ip_reports_data:
        country_code = report.get('cti_results', {}).get('AbuseIPDB', {}).get('Country')
        if country_code and country_code != 'N/A':
            country_counts[country_code] += report.get('stats', {}).get('Total Requests', 0)

    return {
        'Total Requests Logged': len(all_logs),
        'All Unique IPs': unique_ips,
        'Top 5 IPs by Request Volume': sorted(Counter(log['source_ip'] for log in all_logs).items(),
                                              key=lambda item: item[1], reverse=True)[:5],
        '404 to 200 Ratio': f"{(total_4xx / total_200):.2%}" if total_200 > 0 else "N/A",
        '5xx to 200 Ratio': f"{(total_5xx / total_200):.2%}" if total_200 > 0 else "N/A",
        'Top 10 URIs': Counter(log['uri'] for log in all_logs).most_common(10),
        'Status Code Distribution': status_distribution,
        'Method Distribution': Counter(log['http_method'] for log in all_logs),
        'Top Attacking Countries': country_counts.most_common(5)
    }


def calculate_activity_timeline(ip_logs):
    """Calculates request counts per hour for a specific IP to build a timeline."""
    if not ip_logs:
        return {}

    hourly_activity = Counter()
    for log in ip_logs:
        try:
            timestamp_str = log['timestamp'].replace('Z', '+00:00')
            dt_object = datetime.fromisoformat(timestamp_str)
            hourly_activity[dt_object.strftime('%H:00')] += 1
        except (ValueError, TypeError):
            continue

    full_timeline = {f"{h:02d}:00": 0 for h in range(24)}
    full_timeline.update(hourly_activity)
    return dict(sorted(full_timeline.items()))


def calculate_global_activity_timeline(all_logs):
    """Calculates request counts per hour for all logs."""
    if not all_logs:
        return {}

    hourly_activity = Counter()
    for log in all_logs:
        try:
            timestamp_str = log['timestamp'].replace('Z', '+00:00')
            dt_object = datetime.fromisoformat(timestamp_str)
            hourly_activity[dt_object.strftime('%H:00')] += 1
        except (ValueError, TypeError):
            continue

    full_timeline = {f"{h:02d}:00": 0 for h in range(24)}
    full_timeline.update(hourly_activity)
    return dict(sorted(full_timeline.items()))


def categorize_ip_activity(stats, cti_data):
    """Categorizes the type of threat based on IP statistics and CTI."""
    patterns = set()
    abuse_score = cti_data.get('AbuseIPDB', {}).get('Abuse Confidence Score', 0)

    if stats.get('Suspicious User-Agents') != 'None':
        patterns.add("Vulnerability Scanning")
    if stats.get('4xx Client Errors', 0) > 50:
        patterns.add("Forced Browsing / Fuzzing")
    if isinstance(abuse_score, int) and abuse_score > 90:
        patterns.add("High CTI Risk")
    if "flagged as malicious" in str(cti_data.get('VirusTotal', {}).get('Analysis Stats', '')):
        patterns.add("Known Malicious IP")

    return list(patterns) if patterns else ["Generic Suspicious Activity"]

