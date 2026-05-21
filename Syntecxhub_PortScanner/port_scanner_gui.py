import socket
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from datetime import datetime
from queue import Queue

open_ports = []
closed_ports = []
timeout_ports = []
stop_scan = False


def scan_port(host, port, timeout, result_box, progress, total_ports):
    global stop_scan

    if stop_scan:
        return

    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        result = sock.connect_ex((host, port))

        if result == 0:
            open_ports.append(port)
            result_box.insert(tk.END, f"[OPEN] Port {port}\n")
            result_box.see(tk.END)
        else:
            closed_ports.append(port)

        sock.close()

    except socket.timeout:
        timeout_ports.append(port)
    except Exception as e:
        result_box.insert(tk.END, f"[ERROR] Port {port}: {e}\n")
        result_box.see(tk.END)

    progress["value"] += 1


def worker(host, timeout, result_box, progress, total_ports, q):
    while not q.empty():
        port = q.get()
        scan_port(host, port, timeout, result_box, progress, total_ports)
        q.task_done()


def start_scan():
    global open_ports, closed_ports, timeout_ports, stop_scan

    open_ports = []
    closed_ports = []
    timeout_ports = []
    stop_scan = False

    host = host_entry.get().strip()
    start_port = start_port_entry.get().strip()
    end_port = end_port_entry.get().strip()

    if not host or not start_port or not end_port:
        messagebox.showerror("Error", "Please enter host and port range.")
        return

    try:
        start_port = int(start_port)
        end_port = int(end_port)
    except ValueError:
        messagebox.showerror("Error", "Ports must be numbers.")
        return

    if start_port < 1 or end_port > 65535 or start_port > end_port:
        messagebox.showerror("Error", "Enter valid port range: 1 to 65535.")
        return

    try:
        ip = socket.gethostbyname(host)
    except socket.gaierror:
        messagebox.showerror("Error", "Invalid host or domain.")
        return

    result_box.delete(1.0, tk.END)
    result_box.insert(tk.END, f"Scanning Host: {host}\n")
    result_box.insert(tk.END, f"IP Address: {ip}\n")
    result_box.insert(tk.END, f"Port Range: {start_port} - {end_port}\n")
    result_box.insert(tk.END, "-" * 45 + "\n")

    total_ports = end_port - start_port + 1
    progress["value"] = 0
    progress["maximum"] = total_ports

    q = Queue()

    for port in range(start_port, end_port + 1):
        q.put(port)

    thread_count = min(100, total_ports)

    for _ in range(thread_count):
        t = threading.Thread(
            target=worker,
            args=(ip, 1, result_box, progress, total_ports, q),
            daemon=True
        )
        t.start()

    check_scan_complete(q, host, ip, start_port, end_port)


def check_scan_complete(q, host, ip, start_port, end_port):
    if q.unfinished_tasks == 0:
        result_box.insert(tk.END, "-" * 45 + "\n")
        result_box.insert(tk.END, "Scan Completed Successfully!\n")
        result_box.insert(tk.END, f"Open Ports Found: {len(open_ports)}\n")
        result_box.insert(tk.END, f"Closed Ports: {len(closed_ports)}\n")

        save_log(host, ip, start_port, end_port)

        messagebox.showinfo("Completed", "Port scanning completed successfully!")
    else:
        root.after(500, lambda: check_scan_complete(q, host, ip, start_port, end_port))


def save_log(host, ip, start_port, end_port):
    with open("scan_results.txt", "a") as file:
        file.write("\n" + "=" * 50 + "\n")
        file.write("SYNTECXHUB CYBER SECURITY INTERNSHIP\n")
        file.write("Professional TCP Port Scanner\n")
        file.write(f"Date & Time: {datetime.now()}\n")
        file.write(f"Host: {host}\n")
        file.write(f"IP Address: {ip}\n")
        file.write(f"Port Range: {start_port} - {end_port}\n")
        file.write(f"Open Ports: {open_ports}\n")
        file.write(f"Total Open Ports: {len(open_ports)}\n")
        file.write("=" * 50 + "\n")


def stop_scanning():
    global stop_scan
    stop_scan = True
    result_box.insert(tk.END, "\n[STOPPED] Scan stopped by user.\n")


def clear_results():
    result_box.delete(1.0, tk.END)
    progress["value"] = 0


def export_results():
    file_path = filedialog.asksaveasfilename(
        defaultextension=".txt",
        filetypes=[("Text Files", "*.txt")]
    )

    if file_path:
        with open(file_path, "w") as file:
            file.write(result_box.get(1.0, tk.END))
        messagebox.showinfo("Exported", "Results exported successfully!")


root = tk.Tk()
root.title("Syntecxhub Professional TCP Port Scanner")
root.geometry("900x650")
root.resizable(False, False)
root.configure(bg="#0f172a")

title = tk.Label(
    root,
    text="Professional TCP Port Scanner",
    font=("Arial", 24, "bold"),
    bg="#0f172a",
    fg="#38bdf8"
)
title.pack(pady=15)

subtitle = tk.Label(
    root,
    text="Cyber Security Internship Project - Syntecxhub",
    font=("Arial", 12),
    bg="#0f172a",
    fg="white"
)
subtitle.pack()

frame = tk.Frame(root, bg="#1e293b", padx=20, pady=20)
frame.pack(pady=20)

tk.Label(frame, text="Target Host / IP:", font=("Arial", 12), bg="#1e293b", fg="white").grid(row=0, column=0, padx=10, pady=10)
host_entry = tk.Entry(frame, width=30, font=("Arial", 12))
host_entry.grid(row=0, column=1, padx=10, pady=10)
host_entry.insert(0, "scanme.nmap.org")

tk.Label(frame, text="Start Port:", font=("Arial", 12), bg="#1e293b", fg="white").grid(row=1, column=0, padx=10, pady=10)
start_port_entry = tk.Entry(frame, width=30, font=("Arial", 12))
start_port_entry.grid(row=1, column=1, padx=10, pady=10)
start_port_entry.insert(0, "1")

tk.Label(frame, text="End Port:", font=("Arial", 12), bg="#1e293b", fg="white").grid(row=2, column=0, padx=10, pady=10)
end_port_entry = tk.Entry(frame, width=30, font=("Arial", 12))
end_port_entry.grid(row=2, column=1, padx=10, pady=10)
end_port_entry.insert(0, "100")

button_frame = tk.Frame(root, bg="#0f172a")
button_frame.pack(pady=10)

start_btn = tk.Button(button_frame, text="Start Scan", command=start_scan, bg="#22c55e", fg="white", font=("Arial", 12, "bold"), width=15)
start_btn.grid(row=0, column=0, padx=10)

stop_btn = tk.Button(button_frame, text="Stop Scan", command=stop_scanning, bg="#ef4444", fg="white", font=("Arial", 12, "bold"), width=15)
stop_btn.grid(row=0, column=1, padx=10)

clear_btn = tk.Button(button_frame, text="Clear", command=clear_results, bg="#f59e0b", fg="white", font=("Arial", 12, "bold"), width=15)
clear_btn.grid(row=0, column=2, padx=10)

export_btn = tk.Button(button_frame, text="Export", command=export_results, bg="#3b82f6", fg="white", font=("Arial", 12, "bold"), width=15)
export_btn.grid(row=0, column=3, padx=10)

progress = ttk.Progressbar(root, orient="horizontal", length=780, mode="determinate")
progress.pack(pady=15)

result_box = tk.Text(
    root,
    width=100,
    height=18,
    bg="#020617",
    fg="#22c55e",
    font=("Consolas", 11)
)
result_box.pack(pady=10)

footer = tk.Label(
    root,
    text="Developed by Junaid Kotwal | Syntecxhub Cyber Security Internship",
    font=("Arial", 10),
    bg="#0f172a",
    fg="#94a3b8"
)
footer.pack(pady=5)

root.mainloop()