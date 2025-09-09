import socket
from datetime import datetime
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import init, Fore, Style
import ipaddress

init(autoreset=True)  # Initialize colorama

class PortScanner:
    def __init__(self):
        self.open_ports = []
        self.lock = threading.Lock()
        self.scanned_count = 0
        self.total_ports = 0

        # Extendede list o common ports and services
        self.common_ports = {
            21: "FTP",22: "SSH", 23: "TELNET", 25: "SMTP", 26: "RSFTP",
            53: "DNS", 80: "HTTP", 81: "HTTP-Alt", 110: "POP3", 135: "RPC",
            139: "NetBIOS", 143: "IMAP", 443: "HTTPS", 445: "SMB", 993: "IMAPS",
            995: "POP3S", 1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL",
            5900: "VNC", 6379: "Redis", 8080: "HTTP-Proxy", 8443: "HTTPS-Alt",
            9200: "Elasticsearch", 27017: "MongoDB", 5985: "WinRM-HTTP", 5986: "WinRM-HTTPS"
        }

        # Port categories for different scan types
        self.port_categories = {
            "quick": [21, 22, 23, 25, 53, 80, 135, 139, 443, 445, 993, 995, 1723, 3389, 5900, 8080],
            "common": list(range(1, 1001)) + [1433, 1521, 2049, 3306, 3389, 5432, 5900, 6379, 8080, 8443, 9200, 27017],
            "full": list(range(1, 65536))
        }

    def print_banner(self):
        """Print FRX Port Scanner banner"""
        banner = f"""
{Fore.GREEN}
  ███████╗██████╗ ██╗  ██╗    ██████╗  ██████╗ ██████╗ ████████╗
  ██╔════╝██╔══██╗╚██╗██╔╝    ██╔══██╗██╔═══██╗██╔══██╗╚══██╔══╝
  █████╗  ██████╔╝ ╚███╔╝     ██████╔╝██║   ██║██████╔╝   ██║   
  ██╔══╝  ██╔══██╗ ██╔██╗     ██╔═══╝ ██║   ██║██╔══██╗   ██║   
  ██║     ██║  ██║██╔╝ ██╗    ██║     ╚██████╔╝██║  ██║   ██║   
  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝    ╚═╝      ╚═════╝ ╚═╝  ╚═╝   ╚═╝   
                                Port Scanner v1.0
{Style.RESET_ALL}"""
        print(banner)

    def validate_target(self, target):
        # Validate if target is a valid IP or hostname
        try:
            ipaddress.ip_address(target)
            return target
        except ValueError:
            try:
                # Try to resolve hostname
                resolved_ip = socket.gethostname(target)
                print(f"{Fore.GREEN}[INFO] Resolved {target} to {resolved_ip}")
                return resolved_ip
            except socket.gaierror:
                print(f"{Fore.RED}[ERROR] Cannot resolve hostname: {target}")
                return None
            
    def scan_port(self, target, port):
        # Scan a single port
        try: 
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(1)
            result = sock.connect_ex((target, port))
            sock.close()

            with self.lock:
                self.scanned_count += 1

            if result == 0:
                service = self.common_ports.get(port, "Unknown")
                port_info = {
                    'port': port,
                    'service': service,
                    'status': 'Open'
                }

                with self.lock:
                    self.open_ports.append(port_info)
                    print(f"\n{Fore.GREEN}[+] Port {port:<6} | {service:<15} | Open")

                return port_info
            return None
        
        except Exception as e:
            with self.lock:
                self.scanned_count += 1
            return None
        
    def progress_monitor(self, stop_event):
        # Monitor scan progress
        start_time = time.time()
        while not stop_event.is_set():
            elapsed = int(time.time() - start_time)
            mins, secs = divmod(elapsed, 60)

            if self.total_ports > 0:
                progress = (self.scanned_count / self.total_ports) * 100
                print(f"{Fore.CYAN}[PROGRESS] {self.scanned_count}/{self.total_ports} ({progress:.1f}%) - "
                      f"Time: {mins:02d}:{secs:02d} - Found: {len(self.open_ports)} open ports", 
                      end='', flush=True)
            
            time.sleep(0.5)

    def scan_ports(self, target, ports, max_threads=100):
        # Main Scanning function with threading
        print(f"{Fore.CYAN}[INFO] Starting port scan on {target}")
        print(f"{Fore.CYAN}[INFO] Total ports to scan: {len(ports)}")
        print(f"{Fore.CYAN}[INFO] Using {max_threads} threads for faster scanning")
        print(f"{Fore.CYAN}[INFO] Scan started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{Fore.YELLOW}{'='*70}")
        print(f"{Fore.WHITE}{'Port':<6} | {'Service':<15} | {'Status'}")
        print(f"{Fore.YELLOW}{'='*70}")

        self.open_ports = []
        self.scanned_count = 0
        self.total_ports = len(ports)

        # Start progress monitor
        stop_event = threading.Event()
        progress_thread = threading.Thread(target=self.progress_monitor, args=(stop_event,))
        progress_thread.daemon = True
        progress_thread.start()

        start_time = time.time()

        try:
            # Use ThreadPoolExecutor for better thread management
            with ThreadPoolExecutor(max_workers=max_threads) as executor:
                future_to_port = {executor.submit(self.scan_port, target, port): port for port in ports}

                for future in as_completed(future_to_port):
                    try:
                        result = future.result()
                    except Exception as e:
                        pass
        except KeyboardInterrupt:
            print(f"\n{Fore.RED}[!] Scan interrupted by user")
            stop_event.set()
            return
        
        # Stop progress monitor
        stop_event.set()
        progress_thread.join()

        scan_time = time.time() - start_time
        mins, secs = divmod(int(scan_time), 60)

        # Result summary
        print(f"\n{Fore.YELLOW}{'='*70}")
        print(f"{Fore.GREEN}[SCAN COMPLETE]")
        print(f"{Fore.WHITE}Target: {Fore.CYAN}{target}")
        print(f"{Fore.WHITE}Total port scanned: {Fore.CYAN}{self.total_ports}")
        print(f"{Fore.WHITE}Open ports found: {Fore.GREEN}{len(self.open_ports)}")
        print(f"{Fore.WHITE}Scan duration: {Fore.YELLOW}{mins:02d}:{secs:02d}")
        print(f"\n{Fore.YELLOW}{'='*70}")

        if self.open_ports:
            print(f"\n{Fore.GREEN}OPEN PORTS SUMMARY:")
            print(f"{Fore.YELLOW}{'-'*50}")
            for port_info in sorted(self.open_ports, key=lambda x: x['port']):
                print(f"{Fore.GREEN}Port {port_info['port']:<6} | {Fore.CYAN}{port_info['service']:<15} | {Fore.GREEN}Open")
        
        else:
            print(f"\n{Fore.RED}[RESULT] No open ports found on {target}")
            print(f"{Fore.YELLOW}[TIP] Try scanning with different port ranges or check if host is online")

    def scan_top_ports(self, target, count=100):
        # Scan most common ports
        top_100_ports = [
            21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995,
            1723, 3306, 3389, 5900, 8080, 20, 21, 22, 23, 25, 37, 42, 43, 53, 67,
            68, 69, 79, 80, 88, 106, 110, 113, 119, 135, 136, 137, 138, 139, 143, 161,
            162, 177, 179, 389, 427, 443, 444, 445, 464, 465, 487, 513, 514, 515, 543,
            544, 548, 554, 587, 631, 636, 646, 873, 990, 993, 995, 1110, 1433, 1720,
            1723, 1755, 1900, 2000, 2001, 2049, 2121, 2717, 3000, 3128, 3306, 3389,
            3986, 4899, 5000, 5009, 5051, 5060, 5101, 5190, 5357, 5432, 5631, 5666,
            5800, 5900, 6000, 6001, 6646, 7070, 8000, 8008, 8080, 8443, 8888, 9100, 10000
        ]
        
        # Get unique ports and limit to count
        port_list = sorted(list(set(top_100_ports)))[:count]
        
        self.scan_ports(target, port_list)

    def export_results(self, target, filename=None):
        # Export scan result to file
        if not filename:
            timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
            filename = f"port_scan_{target}_{timestamp}.txt"
        try:
            with open(filename, 'w') as f:
                f.write("FRX Port Scanner Results\n")
                f.write("=" * 40 + "\n")
                f.write(f"Target: {target}\n")
                f.write(f"Scan Date: {datetime.now().strftime('Y%-%m-%d %H:%M:%S')}\n")
                f.write(f"Open Ports Found: {len(self.open_ports)}\n\n")

                if self.open_ports:
                    f.write("Open Ports:\n")
                    f.write("-" * 30 + "\n")
                    for port_info in sorted(self.open_ports, key=lambda x: x['ports']):
                        f.write(f"Port {port_info['port']:<6} | {port_info['service']:<15} | Opne\n")
            
                else:
                    f.write("No open ports found.\n")
        
            print(f"{Fore.GREEN}[SUCCESS] Results exported to {filename}")

        except Exception as e:
            print(f"{Fore.RED}[ERROR] Failed to export results: {e}")

def main():
    # Main program
    scanner = PortScanner()
    scanner.print_banner()

    while True:
        print(f"\n{Fore.CYAN}Select scanning option:")
        print(f"{Fore.WHITE}[1] Quick scan (Top 20 ports)")
        print(f"{Fore.WHITE}[2] Common ports (Top 100 ports)")  
        print(f"{Fore.WHITE}[3] Extended scan (1-1000)")
        print(f"{Fore.WHITE}[4] Full scan (1-65535)")
        print(f"{Fore.WHITE}[5] Custom port range")
        print(f"{Fore.WHITE}[6] Export last results")
        print(f"{Fore.WHITE}[0] Back to main menu")
        
        choice = input(f"\n{Fore.YELLOW}Enter your choice: {Fore.WHITE}").strip()
        
        if choice == "0":
            break
        
        if choice in ["1", "2", "3", "4", "5"]:
            target = input(f"{Fore.YELLOW}Enter target IP or hostname: {Fore.WHITE}").strip()
            validated_target = scanner.validate_target(target)
            
            if not validated_target:
                continue
            
            if choice == "1":
                scanner.scan_ports(validated_target, scanner.port_categories["quick"])
            elif choice == "2":
                scanner.scan_top_ports(validated_target, 100)
            elif choice == "3":
                scanner.scan_ports(validated_target, list(range(1, 1001)))
            elif choice == "4":
                print(f"{Fore.YELLOW}[WARNING] Full scan may take 10-30 minutes")
                confirm = input(f"{Fore.YELLOW}Continue? (y/N): {Fore.WHITE}").strip().lower()
                if confirm == 'y':
                    scanner.scan_ports(validated_target, scanner.port_categories["full"])
            elif choice == "5":
                try:
                    start_port = int(input(f"{Fore.YELLOW}Enter start port: {Fore.WHITE}"))
                    end_port = int(input(f"{Fore.YELLOW}Enter end port: {Fore.WHITE}"))
                    if start_port > end_port or start_port < 1 or end_port > 65535:
                        print(f"{Fore.RED}[ERROR] Invalid port range")
                        continue
                    scanner.scan_ports(validated_target, list(range(start_port, end_port + 1)))
                except ValueError:
                    print(f"{Fore.RED}[ERROR] Please enter valid port numbers")

        elif choice == "6":
            if scanner.open_ports:
                target_name = input(f"{Fore.YELLOW}Enter target name for filename: {Fore.WHITE}").strip()
                scanner.export_results(target_name or "unknown")
            else:
                print(f"{Fore.RED}[ERROR] No scan results to export")
        
        else:
            print(f"{Fore.RED}[ERROR] Invalid choice")
            
        


