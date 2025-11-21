# AliyevXThreatAnalyzer

A comprehensive log analysis tool with Cyber Threat Intelligence (CTI) integration and AI-powered threat analysis. This application analyzes web server access logs, enriches them with threat intelligence data from AbuseIPDB and VirusTotal, and provides detailed reports with visualizations and AI-generated insights.

## 🌟 Features

### Core Functionality
- **Log Parsing**: Automatically parses JSON-formatted web server access logs
- **IP Analysis**: Identifies and analyzes suspicious IP addresses from log entries
- **CTI Integration**: Enriches IP data with threat intelligence from:
  - **AbuseIPDB**: Abuse confidence scores, country information, ISP details
  - **VirusTotal**: Multi-vendor malware detection and reputation analysis

### Statistical Analysis
- **Per-IP Statistics**:
  - Total request counts
  - HTTP method distribution
  - Client error (4xx) and server error (5xx) rates
  - Suspicious user-agent detection (sqlmap, nikto, nmap, etc.)
  - Activity timeline visualization
- **Global Statistics**:
  - Total requests and unique IPs
  - Status code distribution
  - Top attacked endpoints (URIs)
  - Top attacking countries with flag emojis
  - Attack pattern categorization

### AI-Powered Analysis
- **Groq AI Integration**: 
  - Per-IP threat analysis with key suspicious behaviors
  - Possible attack scenario identification
  - SOC (Security Operations Center) action recommendations
  - Concise analyst notes for quick review
  - Global threat landscape analysis

### User Interface
- **Modern GUI**: Beautiful dark-themed dashboard built with ttkbootstrap
- **Interactive Visualizations**: 
  - Global activity timeline charts
  - Attack pattern distribution pie charts
  - Geographic threat maps
  - Status code and HTTP method distributions
- **Three Main Views**:
  1. **Dashboard**: Overview with key metrics and visualizations
  2. **IP Deep Dive**: Detailed analysis of each suspicious IP with expandable sections
  3. **Full Text Report**: Complete formatted report with syntax highlighting

### Reporting
- **Multiple Export Formats**:
  - Plain text (TXT)
  - JSON format
  - CSV format (for IP data)
- **Report Features**:
  - Individual IP reports
  - Global summary statistics
  - AI-generated insights and recommendations
  - Raw log samples
  - CTI results summary

## 📋 Prerequisites

- Python 3.7 or higher
- Internet connection (for CTI API calls)
- API keys for:
  - VirusTotal (64-character API key)
  - AbuseIPDB (API key from abuseipdb.com)
  - Groq AI (API key starting with `gsk_`)

## 🚀 Installation

1. **Clone or download this repository**:
   ```bash
   cd "path/to/project"
   ```

2. **Install required dependencies**:
   ```bash
   pip install -r requirements.txt
   ```

   This will install:
   - `requests` - For API calls
   - `groq` - For AI analysis
   - `ttkbootstrap` - For modern GUI components
   - `matplotlib` - For data visualization
   - `pycountry_convert` - For country code conversion

## ⚙️ Configuration

### API Keys Setup

#### Option 1: Using the GUI (Recommended)
1. Launch the application: `python gui.py`
2. On the Settings screen, enter your API keys:
   - **VirusTotal API Key**: Get from [VirusTotal](https://www.virustotal.com/gui/join-us)
   - **AbuseIPDB API Key**: Get from [AbuseIPDB](https://www.abuseipdb.com/pricing)
   - **Groq AI API Key**: Get from [Groq](https://console.groq.com/)
3. Click "Save and Continue"
4. API keys are saved in `settings.json` (local to your machine)

#### Option 2: Manual Configuration
Create a `settings.json` file in the project root:
```json
{
    "vt": "your-virustotal-api-key-here",
    "abuseipdb": "your-abuseipdb-api-key-here",
    "groq": "gsk_your-groq-api-key-here"
}
```

### Application Configuration

Edit `config.py` to customize:
- `USE_GROQ_AI`: Set to `False` to disable AI analysis
- `GROQ_MODEL_NAME`: Change the Groq model (default: `"llama-3.1-8b-instant"`)

Available Groq models:
- `"llama-3.1-8b-instant"` (default, fastest)
- `"llama3-70b-8192"` (more powerful)
- `"mixtral-8x7b-32768"` (balanced)
- `"gemma-7b-it"` (alternative)

## 📖 Usage

### GUI Mode (Recommended)

1. **Launch the application**:
   ```bash
   python gui.py
   ```

2. **Configure API keys** (first time only):
   - Enter all three API keys in the Settings screen
   - Click "Save and Continue"

3. **Upload a log file**:
   - Click "Upload Log File" button
   - Select your log file (`.log` or `.txt` format)
   - The analysis will start automatically

4. **View results**:
   - **Dashboard Tab**: Overview with charts and key metrics
   - **IP Deep Dive Tab**: Detailed analysis of each suspicious IP
   - **Full Text Report Tab**: Complete formatted report

5. **Export reports**:
   - Use the export menu to save reports in TXT, JSON, or CSV format
   - Individual IP reports can also be exported from the IP Deep Dive tab

### Command Line Mode

For batch processing or automation:

```bash
python main.py <path/to/logfile.log>
```

Example:
```bash
python main.py Materials/access_log.txt
```

The CLI mode will:
- Parse the log file
- Analyze each unique IP address
- Check CTI sources for suspicious IPs
- Generate a detailed report in the `reports/` directory

## 📁 Project Structure

```
.
├── main.py                 # CLI entry point
├── gui.py                  # GUI application
├── config.py               # Application configuration
├── parser.py               # Log parsing logic
├── cti.py                  # CTI integration (AbuseIPDB, VirusTotal)
├── stats.py                # Statistical analysis functions
├── report.py               # Report generation
├── ai_integration.py       # Groq AI integration
├── requirements.txt        # Python dependencies
├── settings.json           # API keys (created after first run)
├── Materials/              # Sample log files
│   ├── access_log.txt
│   └── new_log.txt
└── reports/                # Generated reports
    └── assets/             # UI assets (icons, images)
```

## 🔍 Log Format

The application expects JSON-formatted log entries. Each log line should contain a JSON object with the following fields:

```json
{
  "remote_addr": "192.168.1.100",
  "timestamp": "2024-01-15T10:30:45Z",
  "method": "GET",
  "uri": "/api/endpoint",
  "status": 200,
  "user_agent": "Mozilla/5.0..."
}
```

**Required fields**:
- `remote_addr`: Source IP address
- `timestamp`: Timestamp in ISO format
- `method`: HTTP method (GET, POST, etc.)
- `uri`: Request URI/path
- `status`: HTTP status code

**Optional fields**:
- `user_agent`: User agent string

## 📊 Understanding the Results

### Risk Levels

IPs are categorized into risk levels:
- **High Risk**: Abuse score > 50 or multiple threat indicators
- **Medium Risk**: Abuse score 20-50 or moderate indicators
- **Low Risk**: Abuse score < 20 but shows some suspicious activity

### Suspicious Indicators

The system flags IPs as suspicious based on:
- AbuseIPDB confidence score > 25
- VirusTotal malware detections
- Suspicious user-agents (sqlmap, nikto, nmap, etc.)
- High number of 4xx client errors (> 20)

### Attack Patterns

Common attack patterns detected:
- Scanning/Reconnaissance
- Authentication Attacks
- Path Traversal
- Injection Attempts
- DDoS Patterns
- Unknown/Generic

## 🛠️ Troubleshooting

### Common Issues

**1. "API Keys Required" Error**
- Ensure all three API keys are entered in Settings
- Verify keys are correct and not expired
- Check that `settings.json` exists and is valid JSON

**2. "No valid log entries found"**
- Verify your log file is in the expected JSON format
- Check that log entries contain required fields
- Try with the sample log files in `Materials/` directory

**3. GUI Window Doesn't Appear**
- Ensure Python and tkinter are properly installed
- Try running from command line to see error messages
- Check that `ttkbootstrap` is installed: `pip install ttkbootstrap`

**4. Slow Analysis**
- Analysis speed depends on:
  - Number of unique IPs
  - API rate limits (AbuseIPDB, VirusTotal)
  - Internet connection speed
- For large log files, consider processing in batches

**5. API Rate Limit Errors**
- VirusTotal: Free tier has rate limits
- AbuseIPDB: Check your plan's API limits
- Groq: Check your API quota
- The application handles rate limits gracefully and will show errors if limits are exceeded

### Getting Help

If you encounter issues:
1. Check the error messages in the console/terminal
2. Verify your API keys are valid
3. Ensure your log format matches the expected structure
4. Check that all dependencies are installed correctly

## 🔐 Security Notes

- **API Keys**: API keys are stored locally in `settings.json` and are never transmitted except to their respective services
- **Log Files**: Log files are read locally and not uploaded anywhere
- **Privacy**: All analysis is performed locally; only IP lookups are sent to CTI services

## 📝 Example Output

After analysis, you'll get:

1. **Dashboard View**:
   - Total suspicious IPs found
   - High-risk threat count
   - Geographic distribution
   - Activity timeline

2. **Per-IP Analysis**:
   - Threat summary with AI insights
   - CTI results (AbuseIPDB, VirusTotal)
   - Statistical breakdown
   - Activity timeline chart
   - Recommended actions

3. **Global Summary**:
   - Overall statistics
   - Top attacked endpoints
   - Status code distribution
   - Attack pattern analysis
   - AI-generated global insights

## 🚀 Advanced Usage

### Custom Suspicious User-Agents

Edit `stats.py` to add custom suspicious user-agent patterns:
```python
SUSPICIOUS_AGENTS = ['sqlmap', 'nikto', 'your-custom-agent', ...]
```

### Batch Processing Script

Create a script to process multiple log files:
```python
import os
import subprocess

log_dir = "path/to/logs"
for log_file in os.listdir(log_dir):
    if log_file.endswith(".log"):
        subprocess.run(["python", "main.py", os.path.join(log_dir, log_file)])
```

## 📄 License

This project is provided as-is for educational and security analysis purposes.

## 🙏 Acknowledgments

- **AbuseIPDB** for IP reputation data
- **VirusTotal** for multi-vendor threat intelligence
- **Groq** for fast AI inference
- **ttkbootstrap** for the beautiful GUI framework

## 📧 Support

For issues, questions, or contributions, please refer to the project repository.

---

**Note**: Ensure you comply with the terms of service for all third-party APIs (VirusTotal, AbuseIPDB, Groq) when using this tool.
