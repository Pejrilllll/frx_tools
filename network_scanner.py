import subprocess
import threading
import socket
import ipaddress
import platform
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import init, Fore, Back, Style

# Initialize colorama
init(autoreset=True)

class NetworkScanner:
    def __init__(self):
        self.online_hosts=[]
        self.lock = threading.Lock()
        self.scanned_count = 0
        self.total_hosts = 0

    def print_banner(self):
        """Print FRX Network Scanner banner"""
        banner = f"""
    {Fore.GREEN}
  ███████╗██████╗ ██╗  ██╗    ███╗   ██╗███████╗████████╗
  ██╔════╝██╔══██╗╚██╗██╔╝    ████╗  ██║██╔════╝╚══██╔══╝
  █████╗  ██████╔╝ ╚███╔╝     ██╔██╗ ██║█████╗     ██║   
  ██╔══╝  ██╔══██╗ ██╔██╗     ██║╚██╗██║██╔══╝     ██║   
  ██║     ██║  ██║██╔╝ ██╗    ██║ ╚████║███████╗   ██║   
  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝    ╚═╝  ╚═══╝╚══════╝   ╚═╝   
                                Network Scanner v1.0
{Style.RESET_ALL}"""
        print(banner)

    def get_local_network(self):
        # Get the local network range automatically
        try:
            # Connect to external server to get local IP address (Primary Method)
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            local_ip = s.getsockname()[0]
            s.close()

            print(f"{Fore.GREEN}[INFO] Detected local IP: {local_ip}")

            # Convert to network range (assuming /24 subnet)
            network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
            return str(network.network_address), local_ip

        except Exception: 
            try:
                # Method 2 - Hostname resolution
                hostname = socket.gethostname()
                local_ip = socket.gethostbyname(hostname)

                # Skip localhost IPs
                if not local_ip.startswith('127.'):
                    network = ipaddress.IPv4Network(f"{local_ip}/24", strict=False)
                    return str(network.network_address), local_ip
                
            except Exception:
                pass

            try:
                # Method 3 - Manual Input
                print(f"{Fore.YELLOW}[WARNING] Could not auto-detect network.")
                print(f"{Fore.CYAN}Please enter your network manually:")
                print(f"{Fore.WHITE}Example: 192.168.1.0, 10.0.0.0, 172.16.0.0")

                manual_network = input(f"{Fore.YELLOW}Enter network base (e.g., 192.168.1.0): {Fore.WHITE}").strip()

                # Input Validation
                if manual_network:
                    # Add .0 if user only entered 3 octets
                    if manual_network.count('.') == 2:
                        manual_network += ".0"

                    # Validate it's a proper IP
                    ipaddress.IPv4Address(manual_network)
                    return manual_network, manual_network.rsplit('.', 1)[0] + ".1"
            
            except Exception as e:
                print(f"{Fore.RED}[ERROR] Invalid network format: {e}")

            print(f"{Fore.RED}[ERROR] Could not determine local network")
            return None, None

    def ping_host(self, ip):
        # Ping a single host to check if it's online
        try:
            # Cleaner OS detection adn command building
            if platform.system().lower() == "windows":
                command = ["ping", "-n", "1", "-w", "1000", ip]
            else:
                command = ["ping", "-c", "1", "-w", "1", ip]

            result = subprocess.run(command, capture_output=True, text=True, timeout=5)

            with self.lock:
                self.scanned_count += 1

            # Debug output for first 5 IPs
            if self.scanned_count <= 5:
                print(f"{Fore.YELLOW}[DEBUG] Testing {ip} - Return code: {result.returncode}")
                if result.returncode != 0:
                    print(f"{Fore.RED}[DEBUG] Ping output: {result.stdout[:100]}")

            if result.returncode == 0:
                # Try to get hostname
                hostname = self.get_hostname(ip)

                
                host_info = {
                    'ip': ip,
                    'hostname': hostname,
                    'status': 'Online'
                }

                with self.lock:
                    self.online_hosts.append(host_info)
                    print(f"{Fore.GREEN}[+] {ip:<15} | {hostname:<30} | Online")

                return host_info
            else:
                # Show offline hosts for debugging
                if self.scanned_count <= 5:
                    print(f"{Fore.RED}[-] {ip:<15} | Offline/No response")
                return None
        
        except subprocess.TimeoutExpired:
            with self.lock:
                self.scanned_count += 1
            # Debug Timeout messages
            if self.scanned_count <= 5:
                print(f"{Fore.RED}[DEBUG] {ip} - Ping timeout")
            return None
        
        except Exception as e:
            with self.lock:
                self.scanned_count =+ 1
            # Debug error messages
            if self.scanned_count <= 5:
                print(f"{Fore.RED}[DEBUG] {ip} - Error: {e}")
            return None

    def get_hostname(self, ip):
        # Enchanced hostname resolution with multiple methods
        hostname = "Unknown"

        # Method 1 - standard reverse DNS lookup
        try:
            hostname = socket.gethostbyaddr(ip)[0]
            if hostname and not hostname == ip:
                return hostname
        except:
            pass

        # Method 2 - NetBios name resolution (Windows.networks)
        try:
            import subprocess
            if platform.system().lower() == "windows":
                result = subprocess.run(["nbstat", "-A", ip],
                                        capture_output=True, text=True, timeout=3)
                if result.returncode == 0:
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if '<00>' in line and 'UNIQUE' in line:
                            # Extract NetBIOS name
                            netbios_name = line.split()[0].strip()
                            if netbios_name and netbios_name != ip:
                                return f"{netbios_name} (NetBIOS)"
            
        except:
            pass

        # Method 3 - Identify devce type by MAC Address
        try:
            import subprocess
            if platform.system().lower() == "windows":
                result = subprocess.run(["arp", "-a", ip],
                                        capture_output=True, text=True, timeout=2)
                if result.returncode == 0 and ip in result.stdout:
                    # Extract MAC Address and try to indetify vendor
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if ip in line:
                            parts = line.split()
                            if len(parts) >= 2:
                                mac = self.get_mac_vendor(mac)
                                if vendor:
                                    return f"Device ({vendor})"
            
            else: #Linux/Mac
                result = subprocess.run(["arp", ip],
                                        capture_output=True, text=True, timeout=2)
                if result.returncode == 0:
                    lines = result.stdout.split('\n')
                    for line in lines:
                        if ':' in line and ip in line:
                            parts = line.split()
                            for part in parts:
                                if':' in part and len(part) == 17:
                                    vendor = self.get_mac_vendor(mac)
                                    if vendor:
                                        return f"Device ({vendor})"
        
        except:
            pass

        return hostname

    def get_mac_vendor(self, mac):
        # Get device vendor from MAC address (with first 3 octets)
        if not mac or len(mac) < 8:
            return None
        
        # Common MAC address prefixes and name vendors
        mac_vendors = {
            "00:50:56": "VMware",
            "00:0C:29": "VMware", 
            "00:05:69": "VMware",
            "00:1C:42": "Parallels",
            "08:00:27": "VirtualBox",
            "00:15:5D": "Microsoft Hyper-V",
            "00:E0:4C": "Realtek",
            "00:1B:21": "Intel",
            "00:23:24": "Apple",
            "28:16:AD": "Apple",
            "F0:18:98": "Apple",
            "3C:15:C2": "Apple",
            "B8:E8:56": "Apple",
            "00:50:B6": "D-Link",
            "00:21:91": "D-Link",
            "94:10:3E": "Raspberry Pi",
            "B8:27:EB": "Raspberry Pi",
            "DC:A6:32": "Raspberry Pi",
            "00:16:3E": "Xen VPS",
            "00:17:FA": "Xen VPS"
        }

        try:
            mac_prefix = mac.upper()[:8] # First 3 octets
            return mac_vendors.get(mac_prefix)
        except:
            return None

    def test_ping_manually(self):
        # Test ping functionality manually
        print(f"{Fore.CYAN}[TEST] Testing ping functionality...")

        # Test common IPs
        test_ips = ["8.8.8.8", "1.1.1.1", "192.168.1.1", "10.0.0.1"]

        for ip in test_ips:
            print(f"{Fore.YELLOW}Testing {ip}...")
            try:
                if platform.system().lower() == "windows":
                    command = ["ping", "-m", "1", "-w", "1000", ip]
                else:
                    command = ["ping", "-c", "1", "-W", "1", ip]
                
                result = subprocess.run(command, capture_output=True, text=True, timeout=5)

                if result.returncode == 0:
                    print(f"{Fore.GREEN} {ip} is reachable")
                else:
                    print(f"{Fore.RED}{ip} is not reachable")
                    print(f"{Fore.RED} Output: {result.stdout[:150]}")
            except Exception as e:
                print(f"{Fore.RED} {ip} failed with error: {e}")
        
        input(f"\n{Fore.CYAN}Press Enter to continue...")
    
    def quick_local_test(self):
        # Quick test of own IP and router
        base_ip, local_ip = self.get_local_network()
        if not base_ip:
            return
        
        print(f"{Fore.CYAN}[TEST] Testing your local network connectivity...")

        # Test your own IP
        print(f"{Fore.YELLOW}Testing your own IP: {local_ip}")
        result = self.ping_host(local_ip)

        # Test common router IPs
        router_ips = [f"{'.'.join(base_ip.split('.')[:-1])}.1",
                      f"{'.'.join(base_ip.split('.')[:-1])}.254"]
        
        for router_ip in router_ips:
            print(f"{Fore.YELLOW}Testing possible router: {router_ips}")
            result = self.ping_host(router_ip)

        input(f"\n{Fore.CYAN}Press Enter to continue...")
        
    def scan_network_range(self, base_ip, start_range=1, end_range=254, max_threads=50):
        # Scan a range of Ip Addresses
        base_parts = base_ip.split('.')
        network_base = '.'.join(base_parts[:3])

        print(f"{Fore.CYAN}[INFO] Scanning network range: {network_base}.{start_range}-{end_range}")
        print(f"{Fore.CYAN}[INFO] Using {max_threads} threads for faster scanning")
        print(f"{Fore.YELLOW}{'='*70}")
        print(f"{Fore.WHITE}{'IP Address':<15} | {'Hostname':<30} | {'Status'}")
        print(f"{Fore.YELLOW}{'='*70}")

        # Generate list of IPs to scan
        ip_list = [f"{network_base}.{i}" for i in range(start_range, end_range + 1)]
        self.total_hosts = len(ip_list)
        self.scanned_count = 0
        self.online_hosts = []

        start_time = time.time()

        # Use THreadPoolExecutor for concurrent scanning
        with ThreadPoolExecutor(max_workers=max_threads) as executor:
            # Submit all ping tasks
            future_to_ip = {executor.submit(self.ping_host, ip): ip for ip in ip_list}

            # PRocess completed tasks
            for future in as_completed(future_to_ip):
                try:
                    result = future.result()
                    # Progress indicator
                    progress = (self.scanned_count / self.total_hosts) * 100
                    print(f"\r{Fore.BLUE}[PROGRESS] {self.scanned_count}/{self.total_hosts} ({progress:1.f}%) - Found: {len(self.online_hosts)} hosts", end='', flush=True)
                except Exception as e:
                    pass
        
        end_time = time.time()
        scan_duration = end_time - start_time

        # Final results
        print(f"\n{Fore.YELLOW}{'='*70}")
        print(f"{Fore.GREEN}[SCAN COMPLETE]")
        print(f"{Fore.WHITE}Total IPs scanned: {Fore.CYAN}{self.total_hosts}")
        print(f"{Fore.WHITE}Online hosts found: {Fore.GREEN}{len(self.online_hosts)}")
        print(f"{Fore.WHITE}Scan duration: {Fore.YELLOW}{scan_duration:.2f} seconds")
        print(f"{Fore.YELLOW}{'='*70}")

        return self.online_hosts
    
    def scan_custom_range(self, network_ip, start_range, end_range):
        # Scan custom IP range
        if start_range < 0 or end_range > 255 or start_range > end_range:
            print(f"{Fore.RED}[ERROR] Invalid range. Use values between 0-255 and start <= end")
            return []
        
        return self.scan_network_range(network_ip, start_range, end_range)
    
    def scan_full_network(self):
        # Scan full network range (1-254)
        base_ip, local_ip = self.get_local_network()
        if not base_ip:
            return []
        
        print(f"{Fore.CYAN}[INFO] Your local IP: {local_ip}")
        print(f"{Fore.CYAN}[INFO] Scanning network: {base_ip}/24")

        return self.scan_network_range(base_ip, 1, 254)
    
    def export_results(self, filename="nework_scan_results.txt"):
        # Export scan results to file
        try:
            with open(filename, 'w') as f:
                f.write("Network Scan Results\n")
                f.write("=" * 50 + "\n")
                f.write(f"Scan Date: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                f.write(f"Total Online Hosts: {len(self.online_hosts)}\n\n")

                for host in self.online_hosts:
                    f.write(f"IP: {host['ip']:<15} | Hostname: {host['hostname']:<30} | Status: {host['status']}\n")

            print(f"{Fore.GREEN}[SUCCESS] Results exported to {filename}")
        except Exception as e:
            print(f"{Fore.RED}[ERROR] Failed to export relusts: {e}")

def main():
    # Main function to run the network scanner
    scanner = NetworkScanner()
    scanner.print_banner()

    while True:
        print(f"\n{Fore.CYAN}Select scanning option:")
        print(f"{Fore.WHITE}[1] Auto-scan local network (full range)")
        print(f"{Fore.WHITE}[2] Custom IP range scan")
        print(f"{Fore.WHITE}[3] Quick scan (1-50)")
        print(f"{Fore.WHITE}[4] Export last results")
        print(f"{Fore.WHITE}[5] Test ping functionality")
        print(f"{Fore.WHITE}[6] Quick local network test")
        print(f"{Fore.WHITE}[0] Back to main menu")

        choice = input(f"\n{Fore.YELLOW}Enter your choice: {Fore.WHITE}")

        if choice == "1":
            print(f"\n{Fore.YELLOW}Starting full network scan...")
            results = scanner.scan_full_network()
            
        elif choice == "2":
            base_ip, local_ip = scanner.get_local_network()
            if base_ip:
                print(f"\n{Fore.CYAN}Current network: {base_ip}/24")
                try:
                    start = int(input(f"{Fore.YELLOW}Enter start range (1-254): {Fore.WHITE}"))
                    end = int(input(f"{Fore.YELLOW}Enter end range (1-254): {Fore.WHITE}"))
                    print(f"\n{Fore.YELLOW}Starting custom range scan...")
                    results = scanner.scan_custom_range(base_ip, start, end)
                except ValueError:
                    print(f"{Fore.RED}[ERROR] Please enter valid numbers")

        elif choice == "3":
            print(f"\n{Fore.YELLOW}Starting quick scan (range 1-50)...")
            base_ip, local_ip = scanner.get_local_network()
            if base_ip:
                results = scanner.scan_network_range(base_ip, 1, 50)

        elif choice == "4":
            if scanner.online_hosts:
                filename = input(f"{Fore.YELLOW}Enter filename (default: network_scan_result.txt): {Fore.WHITE}").strip()
                if not filename:
                    filename = "network_scan_results.txt"
                scanner.export_results(filename)
            else:
                print(f"{Fore.RED}[ERROR] No scan results to export. Run a scan first.")

        elif choice == "5":
            scanner.test_ping_manually()

        elif choice == "6":
            scanner.quick_local_test()

        elif choice == "0":
            break

        else:
            print(f"{Fore.RED}[ERROR] Invalid choice. Please try again.")

            input(f"\n{Fore.CYAN}Press Enter to continue...")

if __name__ == "__main__":
    main()





