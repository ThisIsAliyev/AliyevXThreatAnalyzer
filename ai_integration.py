from groq import Groq
import config
import logging
import json

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(levelname)s - %(message)s')


def _parse_ai_response(response_text, ip_address="Global"):
    """
    A robust parser to find and decode a JSON object from a string.
    """
    try:
        # Find the start and end of the JSON object
        start_index = response_text.find('{')
        end_index = response_text.rfind('}') + 1
        if start_index != -1 and end_index != 0:
            json_string = response_text[start_index:end_index]
            return json.loads(json_string)
        else:
            logging.error(f"Could not find a valid JSON object in the AI response for {ip_address}: {response_text}")
            return {}
    except json.JSONDecodeError as json_err:
        logging.error(
            f"Failed to decode JSON from Groq response for {ip_address}. Error: {json_err}. Response: {response_text}")
        return {}


def get_groq_analysis(ip_address, cti_results, ip_stats, sample_logs, api_key):
    if not config.USE_GROQ_AI or not api_key:
        return {}

    try:
        client = Groq(api_key=api_key)
    except Exception as e:
        logging.error(f"Failed to initialize Groq client for IP {ip_address}: {e}")
        return {}

    formatted_sample_logs = "\n".join([f"{log['timestamp']} {log['http_method']} {log['uri']}" for log in sample_logs])

    user_prompt = f"""Analyze the provided data for IP address {ip_address} and provide a security analysis as a JSON object.
The JSON object MUST have keys: "short_analyst_note", "key_suspicious_behaviors", "possible_attack_scenarios", "recommended_soc_actions".
- "short_analyst_note" should be a concise string.
- The other keys should be arrays of strings.

CTI: {json.dumps(cti_results)}
Statistics: {json.dumps(ip_stats)}
Sample Logs:
{formatted_sample_logs}

Return ONLY the JSON object.
"""
    messages = [{"role": "system", "content": "You are a senior SOC analyst. Respond with only a valid JSON object."},
                {"role": "user", "content": user_prompt}]

    try:
        chat_completion = client.chat.completions.create(messages=messages, model=config.GROQ_MODEL_NAME,
                                                         temperature=0.5, max_tokens=600)
        text_response = chat_completion.choices[0].message.content
        return _parse_ai_response(text_response, ip_address)
    except Exception as e:
        logging.error(f"Groq API call failed for IP {ip_address}: {e}")
        return {}


def get_groq_global_analysis(global_statistics, all_logs, unique_ips, api_key):
    if not config.USE_GROQ_AI or not api_key:
        return {}

    try:
        client = Groq(api_key=api_key)
    except Exception as e:
        logging.error(f"Failed to initialize Groq client for global analysis: {e}")
        return {}

    # Clean up stats for a cleaner prompt
    stats_for_prompt = global_statistics.copy()
    stats_for_prompt.pop('All Unique IPs', None)

    user_prompt = f"""Analyze the following global log summary and provide insights as a JSON object.
The JSON object MUST have keys: "overall_anomalies", "prioritized_ips", "coordinated_attack_patterns", "soc_recommendations".
Each key's value should be an array of strings.

Global Summary: {json.dumps(stats_for_prompt, indent=2)}

Return ONLY the JSON object.
"""

    messages = [{"role": "system", "content": "You are a senior SOC analyst. Respond with only a valid JSON object."},
                {"role": "user", "content": user_prompt}]

    try:
        chat_completion = client.chat.completions.create(messages=messages, model=config.GROQ_MODEL_NAME,
                                                         temperature=0.5, max_tokens=600)
        text_response = chat_completion.choices[0].message.content
        return _parse_ai_response(text_response)
    except Exception as e:
        logging.error(f"Groq API call failed for global analysis: {e}")
        return {}

