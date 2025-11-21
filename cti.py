import requests

def get_abuseipdb_info(ip_address, api_key):
    """
    Checks IP reputation using the AbuseIPDB API.
    """
    if not api_key:
        return {"error": "AbuseIPDB API key not configured."}

    url = 'https://api.abuseipdb.com/api/v2/check'
    headers = {'Accept': 'application/json', 'Key': api_key}
    params = {'ipAddress': ip_address, 'maxAgeInDays': '90'}

    try:
        response = requests.get(url, headers=headers, params=params, timeout=10)
        response.raise_for_status()
        data = response.json().get('data', {})
        return {
            'Abuse Confidence Score': data.get('abuseConfidenceScore', 0),
            'Total Reports': data.get('totalReports', 0),
            'Country': data.get('countryCode', 'N/A')
        }
    except requests.exceptions.RequestException as e:
        return {'error': f"API request failed: {e}", 'Abuse Confidence Score': 0}


def get_virustotal_info(ip_address, api_key):
    """
    Checks IP reputation using the VirusTotal API.
    """
    if not api_key:
        return {"error": "VirusTotal API key not configured."}

    url = f'https://www.virustotal.com/api/v3/ip_addresses/{ip_address}'
    headers = {'x-apikey': api_key}

    try:
        response = requests.get(url, headers=headers, timeout=10)
        response.raise_for_status()
        stats = response.json().get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
        malicious_count = stats.get('malicious', 0)
        return {
            'Analysis Stats': f"{malicious_count} vendors flagged as malicious." if malicious_count > 0 else "0 vendors flagged as malicious."
        }
    except requests.exceptions.RequestException:
        return {'error': "API request failed or IP not found in VirusTotal."}

