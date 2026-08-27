import tkinter as tk
from tkinter import ttk, messagebox
import socket
import struct
import random
import threading
import time
from scapy.all import *
class NetworkSimulator(tk.Tk):
 def __init__(self):
 super().__init__()
 # Define color scheme
 self.colors = {
 'bg': '#2C3E50', # Dark blue-gray background
 'frame_bg': '#34495E', # Slightly lighter blue-gray
 'text': '#ECF0F1', # Light gray text
 'accent': '#3498DB', # Bright blue accents
 'success': '#2ECC71', # Green for success states
 'warning': '#E74C3C' # Red for warning/stop states
 }
 self.title("Network Traffic Simulator")
 self.geometry("800x600")
 self.configure(bg=self.colors['bg'])

 # Configure ttk styles
 self.style = ttk.Style()
self.style.configure('Main.TFrame', background=self.colors['bg'])
 self.style.configure('Card.TFrame', background=self.colors['frame_bg'])
 self.style.configure('TLabel',
 background=self.colors['frame_bg'],
 foreground=self.colors['text'])
 self.style.configure('Header.TLabel',
 background=self.colors['bg'],
 foreground=self.colors['text'],
 font=('Helvetica', 16, 'bold'))

 # Main container
 self.main_container = tk.Frame(self, bg=self.colors['bg'])
 self.main_container.pack(fill='both', expand=True, padx=20, pady=20)

 # Title
 title = tk.Label(self.main_container,
 text="Network Traffic Simulator",
 font=('Helvetica', 16, 'bold'),
 bg=self.colors['bg'],
 fg=self.colors['text'])
 title.pack(pady=(0, 20))

 # Target Settings Frame
 target_frame = tk.LabelFrame(self.main_container,
 text="Target Settings",
 bg=self.colors['frame_bg'],
 fg=self.colors['text'],
 font=('Helvetica', 11, 'bold'),
 padx=15, pady=15)
 target_frame.pack(fill='x', pady=(0, 15))
ip_frame = tk.Frame(target_frame, bg=self.colors['frame_bg'])
 ip_frame.pack(fill='x', pady=5)

 tk.Label(ip_frame,
 text="Target IP:",
 bg=self.colors['frame_bg'],
 fg=self.colors['text']).pack(side='left')

 self.target_ip = tk.Entry(ip_frame,
 bg=self.colors['bg'],
 fg=self.colors['text'],
 insertbackground=self.colors['text'])
 self.target_ip.pack(side='left', padx=5)

 # Attack Type
 attack_frame = tk.Frame(target_frame, bg=self.colors['frame_bg'])
 attack_frame.pack(fill='x', pady=5)

 tk.Label(attack_frame,
 text="Attack Type:",
 bg=self.colors['frame_bg'],
 fg=self.colors['text']).pack(side='left')

 self.attack_type = ttk.Combobox(attack_frame,
 values=["ARP Spoofing", "DNS Spoofing", "IP Spoofing"],
 state='readonly',
 width=18)
 self.attack_type.pack(side='left', padx=5)
 self.attack_type.set("ARP Spoofing")
params_frame = tk.LabelFrame(self.main_container,
 text="Attack Parameters",
 bg=self.colors['frame_bg'],
 fg=self.colors['text'],
 font=('Helvetica', 11, 'bold'),
 padx=15, pady=15)
 params_frame.pack(fill='x', pady=15)

 # Packet Count
 count_frame = tk.Frame(params_frame, bg=self.colors['frame_bg'])
 count_frame.pack(fill='x', pady=5)

 tk.Label(count_frame,
 text="Packet Count:",
 bg=self.colors['frame_bg'],
 fg=self.colors['text']).pack(side='left')

 self.packet_count = tk.Entry(count_frame,
 bg=self.colors['bg'],
 fg=self.colors['text'],
 insertbackground=self.colors['text'])
 self.packet_count.pack(side='left', padx=5)
 self.packet_count.insert(0, "100")

 # Packet Interval
 interval_frame = tk.Frame(params_frame, bg=self.colors['frame_bg'])
 interval_frame.pack(fill='x', pady=5)

 tk.Label(interval_frame,
 text="Interval (ms):",
 bg=self.colors['frame_bg'],
 fg=self.colors['text']).pack(side='left')

 self.packet_interval = tk.Entry(interval_frame,
 bg=self.colors['bg'],
 fg=self.colors['text'],
 insertbackground=self.colors['text'])
 self.packet_interval.pack(side='left', padx=5)
 self.packet_interval.insert(0, "100")

 # Progress Frame
 progress_frame = tk.LabelFrame(self.main_container,
 text="Progress",
 bg=self.colors['frame_bg'],
 fg=self.colors['text'],
 font=('Helvetica', 11, 'bold'),
 padx=15, pady=15)
 progress_frame.pack(fill='x', pady=15)

 self.progress = ttk.Progressbar(progress_frame, mode='determinate')
 self.progress.pack(fill='x', pady=10)

 self.status_var = tk.StringVar(value="Ready")
 status_label = tk.Label(progress_frame,
 textvariable=self.status_var,
 bg=self.colors['frame_bg'],
 fg=self.colors['text'],
 font=('Helvetica', 10, 'italic'))
 status_label.pack(pady=5)
button_frame = tk.Frame(self.main_container, bg=self.colors['bg'])
 button_frame.pack(fill='x', pady=15)

 self.start_button = tk.Button(button_frame,
 text="▶ Start Simulation",
 command=self.start_simulation,
 bg=self.colors['success'],
 fg=self.colors['text'],
 font=('Helvetica', 10, 'bold'),
 relief='flat',
 padx=15,
 pady=8,
 activebackground=self.colors['success'],
 activeforeground=self.colors['text'])
 self.start_button.pack(side='left', padx=5)

 self.stop_button = tk.Button(button_frame,
 text="⏹ Stop Simulation",
 command=self.stop_simulation,
 bg=self.colors['warning'],
 fg=self.colors['text'],
 font=('Helvetica', 10, 'bold'),
 relief='flat',
 padx=15,
 pady=8,
 state='disabled',
 activebackground=self.colors['warning'],
 activeforeground=self.colors['text'])
 self.stop_button.pack(side='left', padx=5)
f.simulation_running = False
 def start_simulation(self):
 if not self.validate_inputs():
 return

 self.simulation_running = True
 self.start_button.config(state='disabled')
 self.stop_button.config(state='normal')

 # Update progress bar
 self.progress['maximum'] = int(self.packet_count.get())
 self.progress['value'] = 0

 # Start simulation in separate thread
 self.sim_thread = threading.Thread(target=self.run_simulation)
 self.sim_thread.daemon = True
 self.sim_thread.start()

 def stop_simulation(self):
 self.simulation_running = False
 self.start_button.config(state='normal')
 self.stop_button.config(state='disabled')
 self.status_var.set("Simulation stopped")

 def validate_inputs(self):
 try:
 socket.inet_aton(self.target_ip.get())
 int(self.packet_count.get())
 int(self.packet_interval.get())
 return True
except:
 messagebox.showerror("Invalid Input", "Please check IP address and numeric
parameters")
 return False

 def run_simulation(self):
 target_ip = self.target_ip.get()
 attack_type = self.attack_type.get()
 count = int(self.packet_count.get())
 interval = int(self.packet_interval.get()) / 1000.0

 for i in range(count):
 if not self.simulation_running:
 break

 if attack_type == "ARP Spoofing":
 self.send_arp_packet(target_ip)
 elif attack_type == "DNS Spoofing":
 self.send_dns_packet(target_ip)
 else: # IP Spoofing
 self.send_ip_packet(target_ip)

 self.progress['value'] = i + 1
 self.status_var.set(f"Sent packet {i+1}/{count}")
 time.sleep(interval)

 if self.simulation_running:
 self.stop_simulation()
 def send_arp_packet(self, target_ip):
 # Simulate ARP packet

packet = Ether(dst="08:00:27:cb:7e:f5")/ARP(pdst=target_ip)
 sendp(packet, verbose=False)

 def send_dns_packet(self, target_ip):
 # Simulate DNS query
 packet = IP(dst=target_ip)/UDP(dport=53)/DNS(
 rd=1, qd=DNSQR(qname="google.com"))
 send(packet, verbose=False)

 def send_ip_packet(self, target_ip):
 # Simulate IP packet with random source
 source_ip =
f"{random.randint(1,254)}.{random.randint(1,254)}.{random.randint(1,254)}.{random.randi
nt(1,254)}"
 packet = IP(src=source_ip, dst=target_ip)/ICMP()
 send(packet, verbose=False)
def main():
 # Enable high DPI support
 try:
 from ctypes import windll
 windll.shcore.SetProcessDpiAwareness(1)
 except:
 pass

 app = NetworkSimulator()
 app.mainloop()
if __name__ == "__main__":
 main()
