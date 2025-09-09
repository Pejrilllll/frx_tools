# FRX Tools v1.0 🔍

**A comprehensive network security toolkit for educational and penetration testing purposes.**

FRX Tools is a Python-based cybersecurity suite that provides essential network reconnaissance and analysis capabilities. Built with a focus on ease of use and educational value, this toolkit offers both beginners and professionals the ability to perform thorough network assessments.

## 🚀 Features

### 🌐 Network Scanner
- **Auto-detection** of local network ranges with intelligent fallback methods
- **Multi-threaded scanning** for fast network discovery (up to 50 concurrent threads)
- **Advanced hostname resolution** using DNS lookup, NetBIOS, and MAC vendor identification
- **Device type identification** through MAC address analysis (detects VMware, VirtualBox, Apple devices, etc.)
- **Flexible scanning options**: Full network, custom ranges, or quick scans
- **Real-time progress monitoring** with scan statistics
- **Export functionality** for saving scan results

### 🔌 Port Scanner
- **Comprehensive port detection** with service identification
- **Multiple scan modes**:
  - Quick scan (Top 20 most common ports)
  - Common ports (Top 100 ports)
  - Extended scan (1-1000 ports)
  - Full scan (1-65535 ports)
  - Custom port ranges
- **Service fingerprinting** for 25+ common services (HTTP, SSH, FTP, MySQL, etc.)
- **Multi-threaded architecture** for high-speed scanning (up to 100 concurrent threads)
- **Progress tracking** with real-time updates
- **Results export** with detailed reporting

### 🛡️ Additional Features
- **Colorized terminal output** using Colorama for better readability
- **Cross-platform compatibility** (Windows, Linux, macOS)
- **Intelligent error handling** and connection timeout management
- **Educational focus** with detailed scan information and explanations
- **Modular architecture** for easy extension and customization

## 🎯 Use Cases

- **Network Discovery**: Identify active devices on your local network
- **Security Auditing**: Assess open ports and running services
- **Penetration Testing**: Reconnaissance phase of ethical hacking
- **IT Administration**: Network troubleshooting and inventory management
- **Educational Purposes**: Learn about network protocols and security concepts
- **Home Network Analysis**: Understand your personal network setup

## 🔧 Technical Specifications

### Network Scanner Capabilities
- **IP Range Detection**: Automatic local network discovery with /24 subnet assumption
- **Ping Methods**: Platform-specific ping implementations (Windows/Unix)
- **Hostname Resolution**: Multiple fallback methods for device identification
- **MAC Vendor Database**: Built-in database of 20+ common device manufacturers
- **Threading**: Configurable thread pools for optimal performance
- **Progress Tracking**: Real-time scan progress with statistics

### Port Scanner Capabilities
- **Service Database**: Recognition of 25+ common network services
- **Timeout Management**: Configurable connection timeouts (default: 1 second)
- **Port Categories**: Predefined port lists for different scanning needs
- **Results Management**: Comprehensive logging and export functionality
- **Error Handling**: Robust exception handling for network issues

## 📋 Requirements

```
Python 3.6+
colorama
ipaddress (built-in)
socket (built-in)
threading (built-in)
subprocess (built-in)
concurrent.futures (built-in)
```

## ⚠️ Important Notice

**FOR EDUCATIONAL PURPOSES ONLY**

This tool is designed for educational use, authorized penetration testing, and network administration on systems you own or have explicit permission to test. Users are responsible for ensuring compliance with local laws and regulations. The developers are not responsible for any misuse of this software.

## 🎓 Educational Value

FRX Tools serves as an excellent learning platform for:
- Understanding network protocols and communication
- Learning about port scanning techniques and methodologies  
- Exploring network security concepts and vulnerabilities
- Practicing ethical hacking and penetration testing skills
- Gaining hands-on experience with network reconnaissance tools

## 🔮 Planned Features

- **Vulnerability Scanner**: Automated security vulnerability detection
- **Web Crawler**: Website structure analysis and discovery
- **DNS Lookup Tools**: Advanced DNS enumeration capabilities
- **Configuration Panel**: Customizable scan parameters and settings
- **Enhanced Reporting**: HTML and PDF report generation
- **Plugin System**: Extensible architecture for custom modules

---

*FRX Tools - Empowering cybersecurity education and ethical network analysis.*
