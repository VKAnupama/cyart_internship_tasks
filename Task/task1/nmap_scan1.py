# Import required libraries
import nmap
from datetime import datetime
import sys

# Take target input from user
target = input("Enter target IP or hostname: ").strip()

# Create Nmap scanner object
scanner = nmap.PortScanner()

print("\nScanning target... Please wait...\n")

try:
    # Perform SYN scan with service version detection
    # -sS = SYN scan
    # -sV = Service version detection
    scanner.scan(hosts=target, arguments='-sS -sV')

except Exception as e:
    print("Error during scan:", e)
    sys.exit()

# Get current timestamp
scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

# Open report file in write mode
with open("scan_report.txt", "w") as report:
    
    # Write report header
    report.write("=========== NMAP SCAN REPORT ===========\n")
    report.write(f"Scan Time : {scan_time}\n")
    report.write(f"Target    : {target}\n")
    report.write("=========================================\n\n")

    open_port_found = False  # Flag to check if any open ports found

    # Loop through all discovered hosts
    for host in scanner.all_hosts():
        
        report.write(f"Host IP   : {host}\n\n")
        report.write("Open Ports and Services:\n")
        report.write("-----------------------------------------------\n")
        report.write("{:<10} {:<15} {:<20}\n".format("Port", "Service", "Version"))
        report.write("-----------------------------------------------\n")

        # Loop through protocols (usually tcp)
        for proto in scanner[host].all_protocols():
            ports = scanner[host][proto].keys()

            for port in sorted(ports):
                state = scanner[host][proto][port]['state']

                # Only display open ports
                if state == "open":
                    open_port_found = True

                    service = scanner[host][proto][port].get('name', 'N/A')
                    version = scanner[host][proto][port].get('version', 'N/A')

                    # Write data in table format
                    report.write("{:<10} {:<15} {:<20}\n".format(port, service, version))

        report.write("\n")

    # If no open ports found
    if not open_port_found:
        report.write("No open ports were detected.\n\n")

    # Completion note
    report.write("Scan Completed Successfully.\n")
    report.write("=========================================\n")

print("Scan completed. Report saved as scan_report.txt")
