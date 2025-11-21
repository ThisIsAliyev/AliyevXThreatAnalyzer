# config.py

# This file is now primarily for non-secret, application-wide settings.
# API keys are managed via the GUI and stored in settings.json.

# --- Project Information ---
PROJECT_NAME = "AliyevXThreatAnalyzer"
PROJECT_VERSION = "1.0"

# --- Groq AI Integration ---
# Set to True to enable Groq AI analysis, False to disable
USE_GROQ_AI = True

# Define the model to use for Groq API calls
# Other models: "llama3-70b-8192", "mixtral-8x7b-32768", "gemma-7b-it"
GROQ_MODEL_NAME = "llama-3.1-8b-instant"

