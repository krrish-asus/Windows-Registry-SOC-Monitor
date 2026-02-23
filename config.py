import winreg

# List of sensitive registry keys to monitor
MONITORED_KEYS = [

    # Autorun Keys (Persistence Detection)
    (winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\Run"),

    (winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\Run"),

    (winreg.HKEY_CURRENT_USER,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),

    (winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\RunOnce"),

    # Windows Defender Settings (Security Tampering Detection)
    (winreg.HKEY_LOCAL_MACHINE,
     r"Software\Policies\Microsoft\Windows Defender"),

    # UAC Settings (Privilege Escalation Related)
    (winreg.HKEY_LOCAL_MACHINE,
     r"Software\Microsoft\Windows\CurrentVersion\Policies\System"),
]