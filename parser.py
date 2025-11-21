import json


def parse_log_entry(log_line):
    """
    Parses a single line from the access log.
    Extracts key fields from the JSON object within the log line.
    """
    try:
        # Assumes the JSON part is the main content of the line, potentially after some non-JSON prefix.
        # This is more robust than splitting by tabs.
        start_index = log_line.find('{')
        if start_index == -1:
            return None  # No JSON object found

        json_part = log_line[start_index:]
        data = json.loads(json_part)

        # Ensure essential fields exist to be considered a valid log entry
        if not all(k in data for k in ['remote_addr', 'timestamp', 'method', 'uri', 'status']):
            return None

        return {
            'source_ip': data.get('remote_addr'),
            'timestamp': data.get('timestamp'),
            'http_method': data.get('method'),
            'uri': data.get('uri'),
            'status_code': int(data.get('status', 0)),
            'user_agent': data.get('user_agent', 'N/A'),
            'raw_log': log_line.strip()
        }
    except (json.JSONDecodeError, IndexError, ValueError, TypeError):
        # Gracefully skip any malformed log entries
        return None
