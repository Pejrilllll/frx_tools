import os
import time
from colorama import init, Fore, Back, Style
import port_scanner  # Import the network scanner module
import network_scanner


init(autoreset=True) # Initialize colorama

def clear_console():
    # Clear the console based on the operating system
    os.system('cls' if os.name == 'nt' else 'clear')


def print_banner():
    banner = f"""
{Fore.GREEN}
  ███████╗██████╗ ██╗  ██╗
  ██╔════╝██╔══██╗╚██╗██╔╝
  █████╗  ██████╔╝ ╚███╔╝ 
  ██╔══╝  ██╔══██╗ ██╔██╗ 
  ██║     ██║  ██║██╔╝ ██╗
  ╚═╝     ╚═╝  ╚═╝╚═╝  ╚═╝
                        v1.0
{Style.RESET_ALL}"""
    print(banner)

def print_info_section():
    # Print tool Information section
    print(f"{Fore.CYAN}{'='*70}") # Decorative line
    print(f"{Fore.WHITE}Welcome to FRX Tools! {Fore.CYAN}: {Fore.YELLOW}A tools for a [!] Educational Purpose ONLY [!].")
    print(f"{Fore.WHITE}Tool Version {Fore.CYAN}: {Fore.YELLOW}FRX Tools v1.0")
    print(f"{Fore.WHITE}Author {Fore.CYAN}: {Fore.YELLOW}FRX Team")
    print(f"{Fore.WHITE}Status {Fore.CYAN}: {Fore.YELLOW}Active")

def print_menu():
    """Print the main menu options"""
    print(f"\n{Fore.GREEN}[{Fore.WHITE}1{Fore.GREEN}] {Fore.WHITE}Network Scanner")
    print(f"{Fore.GREEN}[{Fore.WHITE}2{Fore.GREEN}] {Fore.WHITE}Port Scanner")
    print(f"{Fore.GREEN}[{Fore.WHITE}3{Fore.GREEN}] {Fore.WHITE}Vulnerability Scanner")
    print(f"{Fore.GREEN}[{Fore.WHITE}4{Fore.GREEN}] {Fore.WHITE}COMING SOON")
    print(f"{Fore.GREEN}[{Fore.WHITE}5{Fore.GREEN}] {Fore.WHITE}COMING SOON")
    print(f"{Fore.GREEN}[{Fore.WHITE}6{Fore.GREEN}] {Fore.WHITE}COMING SOON")
    print(f"{Fore.GREEN}[{Fore.WHITE}0{Fore.GREEN}] {Fore.WHITE}Exit")

def get_user_input():
    """Get user menu selection"""
    try:
        choice = input(f"\n{Fore.CYAN}frx@ubuntu{Fore.WHITE}:{Fore.BLUE}~{Fore.WHITE}$ ")
        return choice.strip()
    except KeyboardInterrupt:
        print(f"\n{Fore.RED}Exiting...")
        return "0"
    
def handle_menu_choice(choice):
    """Handle user menu selection"""
    if choice == "1":
        print(f"{Fore.YELLOW}Network Scanner module loading...")
        time.sleep(1)
        print(f"{Fore.GREEN}[INFO] Network Scanner ready\n")
        network_scanner.main()
    elif choice == "2":
        print(f"{Fore.YELLOW}Port Scanner module loading...")
        time.sleep(1)
        print(f"{Fore.GREEN}[INFO] Port Scanner ready\n")
        port_scanner.main()
    elif choice == "3":
        print(f"{Fore.YELLOW}Vulnerability Scanner module loading...")
        time.sleep(1)
        print(f"{Fore.GREEN}[INFO] Vulnerability Scanner ready\n")
    elif choice == "4":
        print(f"{Fore.YELLOW}Web Crawler module loading...")
        time.sleep(1)
        print(f"{Fore.GREEN}[INFO] Web Crawler ready")
    elif choice == "5":
        print(f"{Fore.YELLOW}DNS Lookup module loading...")
        time.sleep(1)
        print(f"{Fore.GREEN}[INFO] DNS Lookup ready")
    elif choice == "6":
        print(f"{Fore.YELLOW}Opening configuration...")
        time.sleep(1)
        print(f"{Fore.GREEN}[INFO] Configuration panel ready")
    elif choice == "0":
        print(f"{Fore.RED}Shutting down FRX...")
        return False
    else:
        print(f"{Fore.RED}[ERROR] Invalid option. Please try again.")
    
    input(f"\n{Fore.CYAN}Press Enter to continue...")
    return True

def main():
    clear_console()

    while True:
        clear_console()
        print_banner()
        print_info_section()
        print_menu()

        choice = get_user_input()
        if not handle_menu_choice(choice):
            break
        
    print(f"{Fore.GREEN}Thank you for using FRX Tools!{Style.RESET_ALL}")

if __name__ == "__main__":
    # check colorama module
    try:
        import colorama
    except ImportError:
        print("Installing required module 'colorama'...")
        os.system('pip install colorama')
        print("Module 'colorama' installed successfully. Please restart the application.")
        import colorama
    main()
        


