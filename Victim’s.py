import tkinter as tk
from tkinter import ttk, messagebox
import matplotlib.pyplot as plt
from matplotlib.backends.backend_tkagg import FigureCanvasTkAgg
from matplotlib.figure import Figure
from scapy.all import *
import threading
import time
import queue
from collections import deque
class NetworkAnalyzer(tk.Tk):
 def __init__(self):
 super().__init__()
 self.title("Network Traffic Analyzer")
 self.geometry("1024x768")
 self.configure(bg='#f0f0f0')

 # Configure styles
 style = ttk.Style()
 style.theme_use('clam')
 style.configure('TFrame', background='#f0f0f0')
 style.configure('TLabel', background='#f0f0f0', font=('Helvetica', 10))
 style.configure('TButton', font=('Helvetica', 10, 'bold'), padding=5)

 # Create main containers
 self.top_frame = ttk.Frame(self, padding="10 10 10 10")
 self.top_frame.pack(side='top', fill='x')
 self.middle_frame = ttk.Frame(self, padding="10 0 10 0")
 self.middle_frame.pack(side='top', fill='both', expand=True)

 self.stats_frame = ttk.Frame(self, padding="10 10 10 10")
 self.stats_frame.pack(side='top', fill='x')

 self.bottom_frame = ttk.Frame(self, padding="10 10 10 10")
 self.bottom_frame.pack(side='bottom', fill='x')

 # Interface selection and controls
 control_frame = ttk.LabelFrame(self.top_frame, text="Controls", padding="10 10 10
10")
 control_frame.pack(fill='x')

 ttk.Label(control_frame, text="Interface:").pack(side='left', padx=(0, 5))
 self.interface_var = tk.StringVar()
 self.interface_combo = ttk.Combobox(control_frame,
 textvariable=self.interface_var,
 state='readonly', width=20)
 self.interface_combo['values'] = self.get_interfaces()
 self.interface_combo.pack(side='left', padx=5)

 self.start_button = ttk.Button(control_frame, text="▶ Start Monitoring",
 command=self.start_monitoring)
 self.start_button.pack(side='left', padx=5)

 self.stop_button = ttk.Button(control_frame, text="⏹ Stop Monitoring",
 command=self.stop_monitoring, state='disabled')
 self.stop_button.pack(side='left', padx=5)

# Statistics panel
 stats_container = ttk.LabelFrame(self.stats_frame, text="Packet Statistics", padding="10
10 10 10")
 stats_container.pack(fill='x')

 # Create statistics variables
 self.packet_stats = {
 'ARP': {'count': tk.StringVar(value="0"), 'avg_size': tk.StringVar(value="0")},
 'DNS': {'count': tk.StringVar(value="0"), 'avg_size': tk.StringVar(value="0")},
 'IP': {'count': tk.StringVar(value="0"), 'avg_size': tk.StringVar(value="0")}
 }

 # Create statistics display
 for i, protocol in enumerate(['ARP', 'DNS', 'IP']):
 stats_frame = ttk.Frame(stats_container)
 stats_frame.pack(side='left', expand=True, padx=10)

 ttk.Label(stats_frame, text=f"{protocol} Statistics:",
 font=('Helvetica', 10, 'bold')).pack(anchor='w')

 ttk.Label(stats_frame, text=f"Packet Count: ").pack(side='left')
 ttk.Label(stats_frame,
 textvariable=self.packet_stats[protocol]['count']).pack(side='left')

 ttk.Label(stats_frame, text=" Average Size: ").pack(side='left')
 ttk.Label(stats_frame,
 textvariable=self.packet_stats[protocol]['avg_size']).pack(side='left')
 ttk.Label(stats_frame, text=" bytes").pack(side='left')

 # Graph setup
 self.fig = Figure(figsize=(10, 5), facecolor='#f0f0f0')

lf.ax = self.fig.add_subplot(111)
 self.canvas = FigureCanvasTkAgg(self.fig, master=self.middle_frame)
 self.canvas.draw()
 self.canvas.get_tk_widget().pack(fill='both', expand=True)

 # Attack detection panel
 detection_frame = ttk.LabelFrame(self.bottom_frame, text="Attack Detection",
padding="10 10 10 10")
 detection_frame.pack(fill='x')

 self.status_vars = {}
 for attack in ['ARP Spoofing', 'DNS Spoofing', 'IP Spoofing']:
 frame = ttk.Frame(detection_frame)
 frame.pack(side='left', expand=True, padx=10)

 ttk.Label(frame, text=f"{attack}:",
 font=('Helvetica', 10, 'bold')).pack(side='left')
 self.status_vars[attack] = tk.StringVar(value="No Attack Detected")
 ttk.Label(frame, textvariable=self.status_vars[attack],
 font=('Helvetica', 10)).pack(side='left', padx=5)

 # Initialize tracking variables
 self.packet_queue = queue.Queue()
 self.monitoring = False
 self.packet_counts = {
 'ARP': deque(maxlen=50),
 'DNS': deque(maxlen=50),
 'IP': deque(maxlen=50)
 }
 self.packet_sizes = {
 'ARP': deque(maxlen=50),
'DNS': deque(maxlen=50),
 'IP': deque(maxlen=50)
 }
 self.timestamps = deque(maxlen=50)
 def get_interfaces(self):
 # Get list of network interfaces
 interfaces = get_if_list()
 return interfaces
 def start_monitoring(self):
 if not self.interface_var.get():
 messagebox.showerror("Error", "Please select an interface")
 return

 self.monitoring = True
 self.start_button.config(state='disabled')
 self.stop_button.config(state='normal')

 # Start packet capture thread
 self.capture_thread = threading.Thread(target=self.capture_packets)
 self.capture_thread.daemon = True
 self.capture_thread.start()

 # Start analysis thread
 self.analysis_thread = threading.Thread(target=self.analyze_packets)
 self.analysis_thread.daemon = True
 self.analysis_thread.start()

 # Start update thread
 self.update_thread = threading.Thread(target=self.update_graphs)
 self.update_thread.daemon = True
 self.update_thread.start()
 def stop_monitoring(self):
 self.monitoring = False
 self.start_button.config(state='normal')
 self.stop_button.config(state='disabled')

 def capture_packets(self):
 sniff(iface=self.interface_var.get(), prn=self.process_packet,
 store=False, stop_filter=lambda p: not self.monitoring)

 def process_packet(self, packet):
 self.packet_queue.put(packet)

 def analyze_packets(self):
 packet_counts = {'ARP': 0, 'DNS': 0, 'IP': 0}
 packet_sizes = {'ARP': [], 'DNS': [], 'IP': []}
 last_update = time.time()

 while self.monitoring:
 try:
 packet = self.packet_queue.get(timeout=1)

 # Update packet counts and sizes
 if ARP in packet:
 packet_counts['ARP'] += 1
 packet_sizes['ARP'].append(len(packet))
 elif DNS in packet:
 packet_counts['DNS'] += 1
 packet_sizes['DNS'].append(len(packet))

 elif IP in packet:
 packet_counts['IP'] += 1
 packet_sizes['IP'].append(len(packet))

 # Update statistics every second
 current_time = time.time()
 if current_time - last_update >= 1:
 for protocol in ['ARP', 'DNS', 'IP']:
 self.packet_counts[protocol].append(packet_counts[protocol])
 if packet_sizes[protocol]:
 avg_size = sum(packet_sizes[protocol]) / len(packet_sizes[protocol])
 self.packet_sizes[protocol].append(avg_size)
 else:
 self.packet_sizes[protocol].append(0)

 self.timestamps.append(current_time)

 # Reset counters
 packet_counts = {'ARP': 0, 'DNS': 0, 'IP': 0}
 packet_sizes = {'ARP': [], 'DNS': [], 'IP': []}
 last_update = current_time

 # Update statistics display
 self.update_statistics()

 # Detect potential attacks
 self.detect_attacks()

 except queue.Empty:
 continue

 def update_statistics(self):
 for protocol in ['ARP', 'DNS', 'IP']:
 # Update packet count
 if self.packet_counts[protocol]:
 total_count = sum(self.packet_counts[protocol])
 self.packet_stats[protocol]['count'].set(str(total_count))

 # Update average packet size
 if self.packet_sizes[protocol]:
 avg_size = sum(self.packet_sizes[protocol]) / len(self.packet_sizes[protocol])
 self.packet_stats[protocol]['avg_size'].set(f"{avg_size:.1f}")
 def detect_attacks(self):
 # Simple threshold-based detection
 if len(self.packet_counts['ARP']) > 0:
 if self.packet_counts['ARP'][-1] > 50:
 self.status_vars['ARP Spoofing'].set("Potential Attack Detected!")
 else:
 self.status_vars['ARP Spoofing'].set("No Attack Detected")

 if len(self.packet_counts['DNS']) > 0:
 if self.packet_counts['DNS'][-1] > 30:
 self.status_vars['DNS Spoofing'].set("Potential Attack Detected!")
 else:
 self.status_vars['DNS Spoofing'].set("No Attack Detected")

 if len(self.packet_counts['IP']) > 0:
 if self.packet_counts['IP'][-1] > 100:
 self.status_vars['IP Spoofing'].set("Potential Attack Detected!")
 else:
 self.status_vars['IP Spoofing'].set("No Attack Detected")
 def update_graphs(self):
 while self.monitoring:
 if len(self.timestamps) > 1:
 self.ax.clear()

 # Plot packet counts
 times = list(range(len(self.timestamps)))
 self.ax.plot(times, self.packet_counts['ARP'],
 label='ARP', color='red')
 self.ax.plot(times, self.packet_counts['DNS'],
 label='DNS', color='blue')
 self.ax.plot(times, self.packet_counts['IP'],
 label='IP', color='green')

 self.ax.set_xlabel('Time (s)')
 self.ax.set_ylabel('Packets/sec')
 self.ax.legend()
 self.ax.grid(True)
 self.canvas.draw()

 time.sleep(1)
if __name__ == "__main__":
 app = NetworkAnalyzer()
 app.mainloop()

