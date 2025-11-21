import tkinter as tk
from tkinter import filedialog, scrolledtext, messagebox
import ttkbootstrap as ttk
from ttkbootstrap.constants import *
from ttkbootstrap.scrolled import ScrolledFrame
import threading
import queue
from datetime import datetime
import os
import webbrowser
import json
import traceback
import time

# --- Plotting and Visualization ---
import matplotlib
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from collections import Counter

# --- Utilities ---
import pycountry_convert as pc

# --- Import your existing backend modules ---
import parser
import cti
import stats
import report
import config

try:
    import ai_integration
except ImportError:
    ai_integration = None

SETTINGS_FILE = "settings.json"


# --- Helper Functions ---
def get_country_flag(country_code):
    if not country_code or not isinstance(country_code, str) or len(country_code) != 2: return "❓"
    try:
        return "".join(chr(127397 + ord(char)) for char in country_code.upper())
    except (KeyError, TypeError):
        return "🌍"


class CollapsibleIPFrame(ttk.Frame):
    def __init__(self, parent, ip_data, *args, **kwargs):
        super().__init__(parent, *args, **kwargs)
        self.ip_data = ip_data
        self.is_expanded = False
        self.columnconfigure(0, weight=1)
        self.header_frame = ttk.Frame(self, bootstyle=SECONDARY, padding=(10, 5))
        self.header_frame.grid(row=0, column=0, sticky="ew")
        self.header_frame.columnconfigure(1, weight=1)
        self.details_frame = ttk.Frame(self, padding=15)
        self.create_header_widgets()
        self.create_details_widgets()
        self.header_frame.bind("<Button-1>", self.toggle_expand)
        for child in self.header_frame.winfo_children():
            if not isinstance(child, (ttk.Button, ttk.Menubutton)):
                child.bind("<Button-1>", self.toggle_expand)

    def create_header_widgets(self):
        risk_color = self.ip_data.get('risk_style', DARK)
        ttk.Label(self.header_frame, text="●", font=("Helvetica", 16), bootstyle=risk_color).grid(row=0, column=0,
                                                                                                  padx=(5, 10),
                                                                                                  sticky="w")
        flag = get_country_flag(self.ip_data.get('cti_results', {}).get('AbuseIPDB', {}).get('Country'))
        ip_text = f"{self.ip_data['ip']} {flag}"
        ttk.Label(self.header_frame, text=ip_text, font=("Courier New", 14, "bold"), bootstyle=risk_color).grid(row=0,
                                                                                                                column=1,
                                                                                                                sticky="w")

        action_frame = ttk.Frame(self.header_frame, bootstyle=SECONDARY)
        action_frame.grid(row=0, column=2, sticky="e")

        export_btn = ttk.Menubutton(action_frame, text="Export", bootstyle=(INFO, OUTLINE))
        export_btn.pack(side=LEFT, padx=5)

        export_menu = tk.Menu(export_btn, tearoff=0)
        export_menu.add_command(label="Export as TXT", command=lambda: self.download_ip_report('txt'))
        export_menu.add_command(label="Export as JSON", command=lambda: self.download_ip_report('json'))
        export_btn['menu'] = export_menu

        ttk.Button(action_frame, text="📋 Copy", bootstyle=(LIGHT, OUTLINE), command=self.copy_ip_to_clipboard).pack(
            side=LEFT, padx=5)
        self.toggle_arrow = ttk.Label(self.header_frame, text="▶", font=("Helvetica", 14), bootstyle=LIGHT)
        self.toggle_arrow.grid(row=0, column=3, padx=(10, 5), sticky="e")

    def create_details_widgets(self):
        notebook = ttk.Notebook(self.details_frame, bootstyle="dark")
        notebook.pack(fill="both", expand=True, pady=10)
        summary_tab, timeline_tab = ttk.Frame(notebook, padding=10), ttk.Frame(notebook, padding=10)
        notebook.add(summary_tab, text="Threat Summary")
        notebook.add(timeline_tab, text="Activity Timeline")
        self.populate_summary_tab(summary_tab)
        self.create_activity_timeline_chart(timeline_tab)

    def populate_summary_tab(self, parent_tab):
        parent_tab.columnconfigure(0, weight=2);
        parent_tab.columnconfigure(1, weight=1)
        left_frame, right_frame = ttk.Frame(parent_tab), ttk.Frame(parent_tab)
        left_frame.grid(row=0, column=0, sticky="nsew", padx=(0, 10))
        right_frame.grid(row=0, column=1, sticky="nsew", padx=(10, 0))
        groq_analysis = self.ip_data.get('groq_analysis', {})
        ai_note = groq_analysis.get('short_analyst_note', 'AI analysis failed or was inconclusive for this IP.')
        key_behaviors = groq_analysis.get('key_suspicious_behaviors', ['N/A'])
        ttk.Label(left_frame, text="AI Analyst Note", font=("Segoe UI", 12, "bold"), bootstyle=PRIMARY).pack(anchor="w",
                                                                                                             pady=(0,
                                                                                                                   5))
        ttk.Label(left_frame, text=ai_note, wraplength=500, justify=LEFT, font=("Segoe UI", 10)).pack(anchor="w",
                                                                                                      fill="x",
                                                                                                      pady=(0, 15))
        ttk.Label(left_frame, text="Key Suspicious Behaviors (from AI)", font=("Segoe UI", 12, "bold"),
                  bootstyle=PRIMARY).pack(anchor="w", pady=(10, 5))
        behaviors_frame = ttk.Frame(left_frame)
        behaviors_frame.pack(fill="x")
        for behavior in key_behaviors:
            ttk.Button(behaviors_frame, text=behavior, bootstyle=(INFO, "outline"), state="disabled").pack(side=LEFT,
                                                                                                           padx=(0, 5),
                                                                                                           pady=5)
        cti_text = "--- CTI Results ---\n"
        for source, data in self.ip_data.get('cti_results', {}).items():
            for key, value in data.items(): cti_text += f"{key}: {value}\n"
        ttk.Label(right_frame, text=cti_text, font=("Consolas", 10)).pack(anchor="nw")
        stats_text = "\n--- Key Statistics ---\n"
        for key, value in self.ip_data.get('stats', {}).items(): stats_text += f"{key}: {value}\n"
        ttk.Label(right_frame, text=stats_text, font=("Consolas", 10)).pack(anchor="nw")
        cti_links_frame = ttk.Frame(right_frame)
        cti_links_frame.pack(fill="x", pady=15)
        ttk.Button(cti_links_frame, text="View on VirusTotal", command=lambda: self.open_link("vt")).pack(side=LEFT,
                                                                                                          expand=True,
                                                                                                          padx=2)
        ttk.Button(cti_links_frame, text="View on AbuseIPDB", command=lambda: self.open_link("abuse")).pack(side=LEFT,
                                                                                                            expand=True,
                                                                                                            padx=2)

    def create_activity_timeline_chart(self, parent_tab):
        timeline_data = self.ip_data.get('timeline', {})
        if not timeline_data:
            ttk.Label(parent_tab, text="Not enough data for timeline.").pack();
            return
        hours, counts = list(timeline_data.keys()), list(timeline_data.values())
        fig, ax = plt.subplots(figsize=(8, 3), dpi=100)
        self.style_plot(fig, ax)
        ax.plot(hours, counts, color='#00BC8C', marker='o', linestyle='-')
        ax.set_title(f"Request Timeline for {self.ip_data['ip']}", color='white', fontsize=10)
        ax.set_xlabel('Hour of the Day (UTC)', color='white', fontsize=8)
        ax.set_ylabel('Request Count', color='white', fontsize=8)
        fig.tight_layout()
        FigureCanvasTkAgg(fig, master=parent_tab).get_tk_widget().pack(fill="both", expand=True)

    def download_ip_report(self, format_type):
        ip = self.ip_data['ip']
        content = ""
        if format_type == 'txt':
            content = report.generate_single_ip_report_text(self.ip_data)
        elif format_type == 'json':
            content = report.generate_ip_report_json(self.ip_data)

        filename = f'{config.PROJECT_NAME}_ip_report_{ip.replace(".", "_")}_{datetime.now():%Y%m%d_%H%M%S}.{format_type}'
        path = filedialog.asksaveasfilename(initialfile=filename, defaultextension=f".{format_type}",
                                            filetypes=[(f"{format_type.upper()} Files", f"*.{format_type}")])
        if path:
            with open(path, 'w', encoding='utf-8') as f: f.write(content)
            messagebox.showinfo("Success", f"Report saved to:\n{os.path.abspath(path)}", parent=self)

    def toggle_expand(self, event=None):
        if hasattr(event.widget.master, 'menuname'): return
        if isinstance(event.widget, (ttk.Button, ttk.Menubutton)): return
        self.is_expanded = not self.is_expanded
        self.details_frame.grid(row=1, column=0, sticky="ew") if self.is_expanded else self.details_frame.grid_remove()
        self.toggle_arrow.config(text="▼" if self.is_expanded else "▶")

    def copy_ip_to_clipboard(self):
        self.master.winfo_toplevel().clipboard_clear()
        self.master.winfo_toplevel().clipboard_append(self.ip_data['ip'])
        messagebox.showinfo("Copied", f"IP {self.ip_data['ip']} copied.", parent=self)

    def open_link(self, site):
        ip = self.ip_data['ip']
        if site == "vt":
            webbrowser.open_new_tab(f"https://www.virustotal.com/gui/ip-address/{ip}")
        elif site == "abuse":
            webbrowser.open_new_tab(f"https://www.abuseipdb.com/check/{ip}")

    def style_plot(self, fig, ax):
        fig.patch.set_facecolor('#212121');
        ax.set_facecolor('#2E3032')
        ax.tick_params(axis='x', colors='white', labelsize=8);
        ax.tick_params(axis='y', colors='white', labelsize=8)
        for spine in ['top', 'right']: ax.spines[spine].set_color('none')
        for spine in ['left', 'bottom']: ax.spines[spine].set_color('#6c757d')


class AliyevXThreatAnalyzerApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{config.PROJECT_NAME} v{config.PROJECT_VERSION}")
        self.root.geometry("1400x900")
        self.root.eval('tk::PlaceWindow . center')

        try:
            matplotlib.rcParams['font.family'] = 'Segoe UI Emoji'
        except Exception:
            print("Warning: 'Segoe UI Emoji' font not found.")

        self.api_keys = {}
        self.analysis_data = {}
        self.analysis_queue = queue.Queue()
        self.progress_vars = {'percentage': tk.DoubleVar(), 'text': tk.StringVar(), 'time': tk.StringVar()}

        self.settings_frame = ttk.Frame(self.root, padding="20")
        self.upload_frame = ttk.Frame(self.root, padding="20")
        self.loading_frame = ttk.Frame(self.root, padding="20")
        self.results_frame = ttk.Frame(self.root, padding="10")

        for frame in (self.settings_frame, self.upload_frame, self.loading_frame, self.results_frame):
            frame.grid(row=0, column=0, sticky="nsew")
        self.root.grid_rowconfigure(0, weight=1);
        self.root.grid_columnconfigure(0, weight=1)

        self.create_settings_widgets()
        self.create_upload_widgets()
        self.create_loading_widgets()
        self.create_results_widgets()

        self.api_keys = self.load_api_keys()
        if self.are_keys_valid(self.api_keys):
            self.show_frame("upload")
        else:
            self.show_frame("settings")

    def create_settings_widgets(self):
        container = ttk.Frame(self.settings_frame);
        container.place(relx=0.5, rely=0.4, anchor="center")
        ttk.Label(container, text="API Key Configuration", font=("Segoe UI", 24, "bold"), bootstyle=PRIMARY).pack(
            pady=(0, 20))
        ttk.Label(container, text="Enter your API keys to enable CTI and AI features.", justify=CENTER,
                  wraplength=500).pack(pady=(0, 25))
        self.key_entries = {}
        for name, label in {"vt": "VirusTotal API Key", "abuseipdb": "AbuseIPDB API Key",
                            "groq": "Groq AI API Key"}.items():
            frame = ttk.Frame(container);
            frame.pack(fill="x", pady=5)
            ttk.Label(frame, text=label.ljust(20), width=20, font=("Segoe UI", 10)).pack(side=LEFT, padx=5)
            entry = ttk.Entry(frame, width=60, show="*");
            entry.pack(side=LEFT, expand=True, fill="x")
            status = ttk.Label(frame, text="⚪", font=("Helvetica", 14));
            status.pack(side=LEFT, padx=5)
            self.key_entries[name] = {'entry': entry, 'status': status}
            entry.bind("<KeyRelease>", lambda e, n=name: self.validate_key_live(n))
        ttk.Button(container, text="Save and Continue", command=self.handle_save_keys, bootstyle=SUCCESS).pack(pady=30)

    def create_upload_widgets(self):
        container = ttk.Frame(self.upload_frame);
        container.place(relx=0.5, rely=0.5, anchor="center")
        ttk.Label(container, text=config.PROJECT_NAME, font=("Segoe UI", 28, "bold"), bootstyle=PRIMARY).pack(
            pady=(0, 10))
        ttk.Label(container, text="Select a log file to begin analysis.", font=("Segoe UI", 12),
                  bootstyle=SECONDARY).pack(pady=(0, 30))
        ttk.Button(container, text="Upload Log File", command=self.select_file, bootstyle=(SUCCESS, OUTLINE),
                   padding=15).pack()
        ttk.Button(self.upload_frame, text="⚙️ Settings", command=lambda: self.show_frame("settings"),
                   bootstyle=(SECONDARY, OUTLINE)).place(relx=1.0, rely=1.0, anchor="se", x=-10, y=-10)

    def create_loading_widgets(self):
        container = ttk.Frame(self.loading_frame);
        container.place(relx=0.5, rely=0.5, anchor="center")
        self.progress_vars['text'].set("Initializing Analysis...")
        self.progress_vars['time'].set("Calculating remaining time...")
        ttk.Label(container, textvariable=self.progress_vars['text'], font=("Segoe UI", 16), bootstyle=INFO).pack(
            pady=(0, 10))
        self.progress_bar = ttk.Progressbar(container, variable=self.progress_vars['percentage'], mode='determinate',
                                            length=400)
        self.progress_bar.pack(pady=10)
        ttk.Label(container, textvariable=self.progress_vars['time'], font=("Segoe UI", 10), bootstyle=SECONDARY).pack()

    def create_results_widgets(self):
        header = ttk.Frame(self.results_frame);
        header.pack(fill="x", pady=(0, 5))
        ttk.Label(header, text="Analysis Results", font=("Segoe UI", 18, "bold")).pack(side=LEFT)
        ttk.Button(header, text="Analyze Another File", command=self.reset_app, bootstyle=(PRIMARY, OUTLINE)).pack(
            side=RIGHT)
        self.notebook = ttk.Notebook(self.results_frame);
        self.notebook.pack(fill="both", expand=True)
        dash_container, ip_container, report_container = ttk.Frame(self.notebook), ttk.Frame(self.notebook), ttk.Frame(
            self.notebook, padding=10)
        self.notebook.add(dash_container, text=" 📊 Dashboard ");
        self.notebook.add(ip_container, text=" 💻 IP Deep Dive ");
        self.notebook.add(report_container, text=" 📄 Full Text Report ")
        self.dashboard_tab = ScrolledFrame(dash_container, autohide=True);
        self.dashboard_tab.pack(fill="both", expand=True)
        self.ip_deep_dive_tab = ScrolledFrame(ip_container, autohide=True);
        self.ip_deep_dive_tab.pack(fill="both", expand=True)
        self.full_report_text_widget = scrolledtext.Text(report_container, wrap=tk.WORD, font=("Consolas", 10),
                                                         bg="#2E3032", fg="#FFFFFF", relief="flat",
                                                         insertbackground="white")
        self.full_report_text_widget.pack(fill="both", expand=True, pady=5)
        self.full_report_text_widget.tag_config("h1", foreground="#00BC8C", font=("Consolas", 12, "bold"), spacing3=10)
        self.full_report_text_widget.tag_config("h2", foreground="#FFFFFF", font=("Consolas", 11, "bold"), spacing1=5,
                                                spacing3=5)
        self.full_report_text_widget.tag_config("danger", foreground="#E74C3C", font=("Consolas", 10, "bold"))
        export_btn = ttk.Menubutton(report_container, text="Export Full Report", bootstyle=SUCCESS);
        export_btn.pack(pady=5, anchor="e")
        export_menu = tk.Menu(export_btn, tearoff=0)
        export_menu.add_command(label="Export as TXT", command=lambda: self.download_full_report('txt'))
        export_menu.add_command(label="Export as JSON", command=lambda: self.download_full_report('json'))
        export_menu.add_command(label="Export IPs as CSV", command=lambda: self.download_full_report('csv'))
        export_btn['menu'] = export_menu

    def load_api_keys(self):
        try:
            with open(SETTINGS_FILE, 'r') as f:
                keys = json.load(f)
            for name, data in self.key_entries.items():
                data['entry'].delete(0, END);
                data['entry'].insert(0, keys.get(name, ""));
                self.validate_key_live(name)
            return keys
        except (FileNotFoundError, json.JSONDecodeError):
            return {}

    def save_api_keys(self, keys):
        with open(SETTINGS_FILE, 'w') as f: json.dump(keys, f, indent=4)

    def are_keys_valid(self, keys):
        return all(keys.get(k) for k in ['vt', 'abuseipdb', 'groq'])

    def handle_save_keys(self):
        self.api_keys = {name: data['entry'].get() for name, data in self.key_entries.items()}
        if not self.are_keys_valid(self.api_keys):
            messagebox.showwarning("Incomplete Setup", "Please provide all API keys.", parent=self.root);
            return
        self.save_api_keys(self.api_keys)
        messagebox.showinfo("Success", "API keys saved!", parent=self.root);
        self.show_frame("upload")

    def validate_key_live(self, name):
        key = self.key_entries[name]['entry'].get();
        status = self.key_entries[name]['status']
        if not key: status.config(text="⚪", bootstyle=DEFAULT); return
        is_valid = (name == 'vt' and len(key) == 64) or \
                   (name == 'abuseipdb' and len(key) > 64) or \
                   (name == 'groq' and key.startswith("gsk_"))
        status.config(text="✅" if is_valid else "❌", bootstyle=SUCCESS if is_valid else DANGER)

    def select_file(self):
        if not self.are_keys_valid(self.api_keys):
            messagebox.showerror("API Keys Required", "Please configure API keys in settings.", parent=self.root);
            self.show_frame("settings");
            return
        path = filedialog.askopenfilename(title="Select a Log File",
                                          filetypes=[("Log/Text files", "*.log *.txt"), ("All files", "*.*")])
        if path: self.start_analysis_thread(path)

    def start_analysis_thread(self, path):
        self.show_frame("loading")
        self.analysis_queue = queue.Queue()
        threading.Thread(target=self.run_full_analysis, args=(path,), daemon=True).start()
        self.root.after(100, self.check_queue)

    def update_progress(self, current_ip, index, total):
        percentage = (index / total) * 100
        self.progress_vars['percentage'].set(percentage)
        self.progress_vars['text'].set(f"Analyzing IP ({index}/{total}): {current_ip}")

        if index > 1:
            elapsed = time.time() - self.start_time
            avg_time = elapsed / index
            remaining = (total - index) * avg_time
            self.progress_vars['time'].set(f"Estimated time remaining: {int(remaining)} seconds")
        else:
            self.progress_vars['time'].set("Estimating time...")

    def run_full_analysis(self, path):
        try:
            self.start_time = time.time()
            keys = self.load_api_keys()
            with open(path, 'r', encoding='utf-8', errors='ignore') as f:
                all_logs = [log for log in [parser.parse_log_entry(line) for line in f] if log]
            if not all_logs: self.analysis_queue.put({"error": "No valid log entries found."}); return
            unique_ips = sorted(list(set(log['source_ip'] for log in all_logs)));
            ip_reports_data = []

            for i, ip in enumerate(unique_ips):
                self.root.after(0, self.update_progress, ip, i + 1, len(unique_ips))

                ip_logs = [log for log in all_logs if log['source_ip'] == ip]
                cti_data = {"AbuseIPDB": cti.get_abuseipdb_info(ip, keys.get('abuseipdb')),
                            "VirusTotal": cti.get_virustotal_info(ip, keys.get('vt'))}
                ip_stats_data = stats.calculate_ip_statistics(ip_logs)
                abuse_score = cti_data['AbuseIPDB'].get('Abuse Confidence Score', 0)
                is_suspicious = (isinstance(abuse_score, int) and abuse_score > 25) or "flagged" in str(
                    cti_data['VirusTotal'].get('Analysis Stats', '')) or (
                                            ip_stats_data and ip_stats_data.get('Suspicious User-Agents') != 'None')
                if is_suspicious:
                    groq = ai_integration.get_groq_analysis(ip, cti_data, ip_stats_data, ip_logs[:5], keys.get(
                        'groq')) if config.USE_GROQ_AI and ai_integration else {}
                    risk = (abuse_score / 10 if isinstance(abuse_score, int) else 0)
                    if "vendors flagged" in str(cti_data['VirusTotal'].get('Analysis Stats', '')):
                        try:
                            risk += int(str(cti_data['VirusTotal']['Analysis Stats']).split()[0]) * 5
                        except (ValueError, IndexError):
                            pass

                    risk_level = "High" if risk >= 50 else "Medium" if risk >= 20 else "Low"
                    style = DANGER if risk_level == "High" else WARNING if risk_level == "Medium" else INFO

                    ip_reports_data.append(
                        {'ip': ip, 'stats': ip_stats_data, 'cti_results': cti_data, 'groq_analysis': groq,
                         'risk_score': risk, 'risk_level': risk_level, 'risk_style': style,
                         'timeline': stats.calculate_activity_timeline(ip_logs),
                         'attack_patterns': stats.categorize_ip_activity(ip_stats_data, cti_data)})

            self.progress_vars['text'].set("Finalizing report...")
            global_stats = stats.calculate_global_statistics(all_logs, unique_ips, ip_reports_data)
            global_stats['Global Timeline'] = stats.calculate_global_activity_timeline(all_logs)
            if config.USE_GROQ_AI and ai_integration: global_stats[
                'groq_global_analysis'] = ai_integration.get_groq_global_analysis(global_stats, all_logs, unique_ips,
                                                                                  keys.get('groq'))
            self.analysis_data = {"ip_reports": ip_reports_data, "global_stats": global_stats}
            self.analysis_queue.put(self.analysis_data)
        except Exception:
            self.analysis_queue.put({"error": f"An unexpected error occurred:\n{traceback.format_exc()}"})

    def check_queue(self):
        try:
            result = self.analysis_queue.get_nowait()
            if "error" in result:
                messagebox.showerror("Error", result["error"], parent=self.root); self.reset_app()
            else:
                self.show_dashboard(result)
        except queue.Empty:
            self.root.after(100, self.check_queue)

    def show_dashboard(self, data):
        self.analysis_data = data
        self.progress_bar.stop()
        for tab in [self.dashboard_tab, self.ip_deep_dive_tab]:
            for widget in tab.winfo_children(): widget.destroy()
        self.create_dashboard_widgets(self.dashboard_tab, data)
        self.populate_ip_list(self.ip_deep_dive_tab, data['ip_reports'])
        self.populate_full_report_styled()
        self.show_frame("results")

    def create_dashboard_widgets(self, parent, data):
        parent.columnconfigure(0, weight=1)
        timeline = ttk.Frame(parent);
        timeline.grid(row=0, column=0, sticky="ew", pady=(0, 10))
        self.create_global_timeline_chart(timeline, data)
        overview = ttk.Frame(parent);
        overview.grid(row=1, column=0, sticky="ew", pady=(0, 10))
        overview.columnconfigure((0, 1, 2), weight=1)
        self.create_overview_meters(overview, data)
        visuals = ttk.Frame(parent);
        visuals.grid(row=2, column=0, sticky="ew")
        visuals.columnconfigure((0, 1), weight=1)
        self.create_charts(visuals, data)
        extra = ttk.Frame(parent);
        extra.grid(row=3, column=0, sticky="ew", pady=10)
        extra.columnconfigure(0, weight=2);
        extra.columnconfigure(1, weight=1)
        self.create_extra_charts(extra, data)

    def create_global_timeline_chart(self, parent, data):
        timeline = data['global_stats'].get('Global Timeline', {})
        if timeline:
            hours, counts = list(timeline.keys()), list(timeline.values())
            fig, ax = plt.subplots(figsize=(12, 3), dpi=100);
            self.style_plot(fig, ax)
            ax.plot(hours, counts, color='#007bff', linewidth=2)
            ax.fill_between(hours, counts, color='#007bff', alpha=0.3)
            ax.set_title("Global Activity Timeline (All IPs)", color="white", fontsize=12)
            ax.set_ylabel('Total Requests', color='white', fontsize=8);
            ax.tick_params(axis='x', rotation=45)
            for i, label in enumerate(ax.get_xticklabels()):
                if i % 2 != 0: label.set_visible(False)
            fig.tight_layout()
            FigureCanvasTkAgg(fig, master=parent).get_tk_widget().pack(fill='both', expand=True, pady=10)

    def create_overview_meters(self, parent, data):
        high_risk = sum(1 for ip in data['ip_reports'] if ip['risk_level'] == "High")
        ttk.Meter(parent, metersize=180, amountused=len(data['ip_reports']),
                  amounttotal=len(data['global_stats']['All Unique IPs']), interactive=False, subtext="Suspicious IPs",
                  bootstyle=INFO, textright=f"of {len(data['global_stats']['All Unique IPs'])}").grid(row=0, column=0,
                                                                                                      padx=10, pady=10)
        ttk.Meter(parent, metersize=180, amountused=high_risk, amounttotal=len(data['ip_reports']) or 1,
                  interactive=False, subtext="High-Risk Threats", bootstyle=DANGER).grid(row=0, column=1, padx=10,
                                                                                         pady=10)
        ttk.Meter(parent, metersize=180, amountused=len(data['global_stats']['Top Attacking Countries']),
                  amounttotal=max(1, len(data['global_stats']['Top Attacking Countries'])), interactive=False,
                  subtext="Threat Geography", bootstyle=WARNING, textleft="Countries").grid(row=0, column=2, padx=10,
                                                                                            pady=10)

    def create_charts(self, parent, data):
        chart1 = ttk.Frame(parent);
        chart1.grid(row=0, column=0, sticky="nsew", padx=5)
        patterns = Counter([p for r in data['ip_reports'] for p in r['attack_patterns']])
        if patterns:
            fig, ax = plt.subplots(figsize=(5, 4), dpi=100);
            self.style_plot(fig, ax)
            wedges, _, autotexts = ax.pie(patterns.values(), labels=patterns.keys(), autopct='%1.1f%%', startangle=90,
                                          wedgeprops=dict(width=0.4), pctdistance=0.8,
                                          textprops={'color': "w", 'fontsize': 8})
            plt.setp(autotexts, size=8, weight="bold", color="black")
            ax.set_title("Attack Pattern Distribution", color="white", fontsize=12)
            FigureCanvasTkAgg(fig, master=chart1).get_tk_widget().pack()
        chart2 = ttk.Frame(parent, padding=10);
        chart2.grid(row=0, column=1, sticky="nsew", padx=5)
        countries = data['global_stats']['Top Attacking Countries']
        if countries:
            def get_name(c):
                try:
                    return pc.country_alpha2_to_country_name(c)
                except:
                    return c

            codes = [f"{get_country_flag(c[0])} {get_name(c[0])}" for c in countries]
            counts = [c[1] for c in countries]
            fig, ax = plt.subplots(figsize=(5, 4), dpi=100);
            self.style_plot(fig, ax)
            ax.barh(codes, counts, color='#ffc107');
            ax.set_title("Top Attacking Countries", color="white", fontsize=12)
            ax.invert_yaxis();
            fig.tight_layout();
            FigureCanvasTkAgg(fig, master=chart2).get_tk_widget().pack(fill='both', expand=True)

    def create_extra_charts(self, parent, data):
        uri_frame = ttk.Frame(parent);
        uri_frame.grid(row=0, column=0, sticky="nsew", padx=5)
        status_frame = ttk.Frame(parent);
        status_frame.grid(row=0, column=1, sticky="nsew", padx=5)
        status_frame.columnconfigure((0, 1), weight=1)
        uris = data['global_stats'].get('Top 10 URIs', [])
        if uris:
            labels = [u[:55] + '...' if len(u) > 55 else u for u, _ in uris]
            counts = [c for _, c in uris]
            fig, ax = plt.subplots(figsize=(8, 4), dpi=100);
            self.style_plot(fig, ax)
            ax.barh(labels, counts, color='#17a2b8');
            ax.set_title("Top 10 Attacked Endpoints", color="white", fontsize=12)
            ax.invert_yaxis();
            fig.subplots_adjust(left=0.4);
            FigureCanvasTkAgg(fig, master=uri_frame).get_tk_widget().pack(fill='both', expand=True)
        status = data['global_stats'].get('Status Code Distribution', {})
        if status:
            colors = ['#28a745', '#ffc107', '#dc3545', '#6c757d', '#343a40', '#007bff']
            fig, ax = plt.subplots(figsize=(3.5, 3.5), dpi=100);
            self.style_plot(fig, ax)
            wedges, _ = ax.pie(status.values(), startangle=90, colors=colors[:len(status)])
            ax.legend(wedges, status.keys(), title="Codes", loc="center left", bbox_to_anchor=(1, 0, 0.5, 1),
                      prop={'size': 8})
            ax.set_title("Status Codes", color="white", fontsize=10);
            fig.tight_layout();
            FigureCanvasTkAgg(fig, master=status_frame).get_tk_widget().grid(row=0, column=0, padx=5)
        methods = data['global_stats'].get('Method Distribution', {})
        if methods:
            # Show only top 5 methods in GUI to avoid clutter
            sorted_methods = sorted(methods.items(), key=lambda x: x[1], reverse=True)
            top_5_methods = dict(sorted_methods[:5])
            
            # Calculate percentages for legend
            total = sum(top_5_methods.values())
            method_labels = [f"{method}: {count} ({count/total*100:.1f}%)" 
                           for method, count in sorted_methods[:5]]
            
            # Use distinct colors for the top 5 methods
            colors = ['#007bff', '#28a745', '#ffc107', '#dc3545', '#17a2b8', '#6c757d', '#343a40', '#fd7e14']
            
            fig, ax = plt.subplots(figsize=(3.5, 3.5), dpi=100);
            self.style_plot(fig, ax)
            # Create pie chart without labels on slices (clean chart)
            wedges, _ = ax.pie(top_5_methods.values(), startangle=90, 
                              colors=colors[:len(top_5_methods)])
            # Create legend on the right side with method names and percentages
            legend = ax.legend(wedges, method_labels, title="Methods", loc="center left", 
                              bbox_to_anchor=(1, 0, 0.5, 1), prop={'size': 8}, 
                              title_fontsize=9, frameon=True, facecolor='#2E3032', 
                              edgecolor='#6c757d')
            # Style legend text colors (compatible with all matplotlib versions)
            legend.get_title().set_color('white')
            for text in legend.get_texts():
                text.set_color('white')
            ax.set_title("HTTP Methods (Top 5)", color="white", fontsize=10);
            fig.tight_layout();
            FigureCanvasTkAgg(fig, master=status_frame).get_tk_widget().grid(row=0, column=1, padx=5)

    def populate_ip_list(self, parent, reports):
        if not reports:
            ttk.Label(parent, text="No suspicious IPs were found.", font=("Segoe UI", 12)).pack(pady=20)
        else:
            for data in sorted(reports, key=lambda x: x.get('risk_score', 0), reverse=True):
                CollapsibleIPFrame(parent, data).pack(fill="x", pady=2, padx=5)

    def populate_full_report_styled(self):
        self.full_report_text_widget.config(state=tk.NORMAL)
        self.full_report_text_widget.delete(1.0, tk.END)
        self.full_report_text = report.generate_full_report(self.analysis_data['ip_reports'],
                                                            self.analysis_data['global_stats'], [])

        for i, line in enumerate(self.full_report_text.split('\n')):
            start, end = f"{i + 1}.0", f"{i + 1}.{len(line)}"
            tags = []
            if line.startswith("===") or line.startswith("###"):
                tags.append("h1")
            elif line.startswith("---"):
                tags.append("h2")
            if "malicious" in line.lower() or "high abuse" in line.lower() or "suspicious user-agent" in line.lower(): tags.append(
                "danger")
            self.full_report_text_widget.insert(tk.END, line + '\n', tags)
        self.full_report_text_widget.config(state=tk.DISABLED)

    def download_full_report(self, format_type):
        content = ""
        if format_type == 'txt':
            content = report.generate_full_report(self.analysis_data['ip_reports'], self.analysis_data['global_stats'],
                                                  [])
        elif format_type == 'json':
            content = report.generate_full_report_json(self.analysis_data)
        elif format_type == 'csv':
            content = report.generate_csv_report(self.analysis_data['ip_reports'])

        filename = f'{config.PROJECT_NAME}_report_{datetime.now():%Y%m%d_%H%M%S}.{format_type}'
        path = filedialog.asksaveasfilename(initialfile=filename, defaultextension=f".{format_type}",
                                            filetypes=[(f"{format_type.upper()} Files", f"*.{format_type}")])
        if path:
            with open(path, 'w', encoding='utf-8') as f: f.write(content)
            messagebox.showinfo("Success", f"Report saved to:\n{os.path.abspath(path)}", parent=self.root)

    def reset_app(self):
        self.show_frame("upload")

    def show_frame(self, name):
        getattr(self, f"{name}_frame").tkraise()

    def style_plot(self, fig, ax):
        fig.patch.set_facecolor('#212121');
        ax.set_facecolor('#2E3032')
        ax.tick_params(axis='x', colors='white', labelsize=8);
        ax.tick_params(axis='y', colors='white', labelsize=8)
        for s in ['top', 'right']: ax.spines[s].set_color('none')
        for s in ['left', 'bottom']: ax.spines[s].set_color('#6c757d')


if __name__ == "__main__":
    try:
        from ctypes import windll

        windll.shcore.SetProcessDpiAwareness(1)
    except ImportError:
        pass
    root = ttk.Window(themename="darkly")
    app = AliyevXThreatAnalyzerApp(root)
    root.mainloop()

